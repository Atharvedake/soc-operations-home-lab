# SOC Operations & Blue Team Home Lab Portfolio

**Author:** Atharv Edake  
**Focus:** Security Operations (SOC Tier 1–2), SIEM Engineering, Threat Hunting, Network IDS/IPS, & Incident Response  

---

## Lab Architecture Overview

This repository documents hands-on Blue Team and SOC lab projects built in an isolated VirtualBox environment, complete with configurations, detection rules, PCAP analysis, screenshots, and formal SOC Incident Investigation Reports.

```text
[ Attacker VM (Kali) ] ---> [ Isolated Lab Network ] ---> [ Endpoints (Windows + Sysmon / Ubuntu) ]
                                                                     |
                                                          (Telemetry & Logs)
                                                                     v
                                                           [ Wazuh SIEM Server ]
                                                                     |
                                                          (Alerts & Triage)
                                                                     v
                                                       [ osTicket IR Workflow ]
```

---

## Project Modules & Progress

| # | Module | Key Tools & Skills | Status |
| :--- | :--- | :--- | :--- |
| 01 | [Centralized SIEM Log Pipelines & Alert Correlation](./01-wazuh-siem-lab/README.md) | Wazuh SIEM, Custom Rules (Rule 5710), Active Response, Linux & Windows Agents | ✅ Completed |
| 02 | [Threat Detection & Authentication Log Analysis](./02-log-analysis-hunting/README.md) | Windows Event ID 4625/4624/4672, Sysmon, Linux `auth.log`, MITRE ATT&CK, SOC Reports | ✅ Completed |
| 03 | [Network Traffic Analysis & IDS/IPS Threat Hunting](./03-network-ids-pcap/README.md) | Suricata IDS, Wireshark, Zeek, PCAP Analysis, Nmap/SYN Flood Detection | ✅ Completed |
| 04 | [Incident Response Ticketing & Help Desk Workflow](./04-osticket-ir-workflow/README.md) | Docker, osTicket, NIST IR Framework, SLA & Severity Triage | ✅ Completed |
| 05 | [Active Directory Identity & Access Management Lab](./05-active-directory-iam/README.md) | Windows Server, AD DS, OUs, Security Groups, RBAC | ⏳ Planned |

---

## Repository Structure

- `01-wazuh-siem-lab/` — SIEM installation notes, `ossec.conf` / custom rules, active response configs, and dashboard screenshots.
- `02-log-analysis-hunting/` — Authentication hunt queries, MITRE ATT&CK mappings, and formal SOC Incident Investigation Reports.
- `03-network-ids-pcap/` — Suricata custom rules, Zeek logs, PCAP walkthroughs, and Wireshark screenshots.
- `04-osticket-ir-workflow/` — `docker-compose.yml` for osTicket, NIST IR playbooks, and ticket screenshots.
- `05-active-directory-iam/` — AD DS topology, OU/RBAC documentation, and verification screenshots.
