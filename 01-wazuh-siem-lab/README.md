# Module 01: Centralized SIEM Log Pipelines & Alert Correlation (Wazuh)

## Objective
Engineer a centralized SIEM ingestion and detection pipeline using Wazuh (built on Filebeat-OSS, OpenSearch Indexer, and OpenSearch Dashboards), onboard Linux and Windows endpoints, build multi-layer custom correlation rules, monitor critical web directories with realtime File Integrity Monitoring (FIM), automate containment via Active Response (`firewall-drop`), and visualize telemetry on a custom interactive SOC dashboard.

---

## Log Ingestion & Correlation Pipeline Architecture

```text
[ Target-Ubuntu (001) ] ──(journald, Apache, Suricata EVE, FIM)──┐
                                                                  ├──► [ Wazuh Manager (10.10.10.3) ]
[ WinServer-DC (002) ]  ──(Security 4625/4624/4672, Sysmon)──────┘      │  remoted (TCP 1514)
                                                                         │  analysisd (Decoders + local_rules.xml)
                                                                         ▼
                                                                  [ Filebeat-OSS ]
                                                                         │
                                                                         ▼
                                                                  [ Wazuh Indexer (OpenSearch) ]
                                                                         │
                                                                         ▼
                                                                  [ Wazuh Dashboard (Kibana Fork) ]
```

---

## Lab Topology

| Role | Hostname / Agent ID | IP Address | Network |
| :--- | :--- | :--- | :--- |
| SIEM Manager | `wazuh-server` | `10.10.10.3` / `192.168.56.101` | `SOC-Lab-Net` + `vboxnet0` |
| Linux Endpoint | `Target-Ubuntu` (`target-ubuntu`, ID `001`) | `10.10.10.4` / `192.168.56.102` | `SOC-Lab-Net` + `vboxnet0` |
| Windows Endpoint | `WinServer-DC` (`winserver-dc`, ID `002`) | `10.10.10.x` / `192.168.56.103` | `SOC-Lab-Net` + `vboxnet0` |
| Attacker | Host Kali Linux | `192.168.56.1` | `vboxnet0` |

---

## Implemented Engineering & Controls

1. **Custom Correlation Rules ([local_rules.xml](./configs/local_rules.xml)):**
   - **`Rule 100010` (Level 10):** Correlates 5+ `Rule 5710` SSH invalid-user failures from the same IP within 60 seconds (`T1110.001`).
   - **`Rule 100011` (Level 10):** Correlates 5+ `Rule 60122` Windows failed logon events (`Event ID 4625`) within 60 seconds (`T1110.001`).
   - **`Rule 100012` (Level 10):** Correlates 10+ `Rule 31101` Apache HTTP `404` responses from the same IP within 30 seconds (`T1595.003`).
2. **Automated Active Response ([active-response.conf](./configs/active-response.conf)):**
   - Executes `firewall-drop` locally on the targeted endpoint for 120 seconds when `Rule 100010` triggers (`Rule 651` block / `Rule 652` unblock).
3. **Realtime File Integrity Monitoring (FIM):**
   - Configured `<directories check_all="yes" realtime="yes" report_changes="yes">/var/www/html</directories>` on `Target-Ubuntu`; validated instant detection of unauthorized PHP file creation (`Rule 554`, MD5 hash logged) and deletion (`Rule 553`).
4. **Custom Interactive SOC Dashboard:**
   - Built **`SOC Operations Overview`** in OpenSearch Dashboards (`wazuh-alerts-*`) tracking alert severity timeline, top MITRE ATT&CK techniques, top attacker source IPs, and top alert signatures.

---

## Verification & Evidence

- **Wazuh SIEM Overview Dashboard:**  
  ![Wazuh Dashboard](./screenshots/01-wazuh-dashboard.png)

- **Endpoint Agent Active (`target-ubuntu`):**  
  ![Wazuh Agent Active](./screenshots/02-wazuh-agent-active.png)

- **Baseline SSH Brute-Force Detection (Rule `5710`):**  
  ![Rule 5710 Alert](./screenshots/03-rule-5710-alert.png)

- **Custom Correlation (`100010`, Level 10) & Firewall-Drop Active Response (`651`):**  
  ![Custom Rule and Active Response](./screenshots/04-custom-rule-active-response.png)

- **Web 404 Burst Correlation (`100012`) & Realtime FIM (`554` / `553`):**  
  ![FIM and Web 404 Correlation](./screenshots/05-fim-and-web-correlation.png)

- **Custom Interactive `SOC Operations Overview` Dashboard:**  
  ![Custom SOC Operations Dashboard](./screenshots/06-custom-soc-dashboard.png)
