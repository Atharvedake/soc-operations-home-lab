# Module 01: Centralized SIEM Log Pipelines & Alert Correlation (Wazuh)

## Objective
Deploy a centralized Wazuh SIEM manager, onboard a Linux endpoint (`target-ubuntu`), detect SSH brute-force attempts via Rule `5710`, build a custom high-severity correlation rule (`100010`, Level 10), and automate attacker IP blocking using Wazuh Active Response (`firewall-drop`).

---

## Lab Topology

| Role | Hostname / Interface | IP Address | Network |
| :--- | :--- | :--- | :--- |
| SIEM Manager | `wazuh-server` | `10.10.10.3` / `192.168.56.x` | `SOC-Lab-Net` + `vboxnet0` |
| Monitored Endpoint | `Target-Ubuntu` (`target-ubuntu`, ID `001`) | `10.10.10.4` / `192.168.56.x` | `SOC-Lab-Net` + `vboxnet0` |
| Attacker | Host Kali Linux | `192.168.56.1` | `vboxnet0` |

---

## Implementation Steps

1. **Network Isolation:** Configured VirtualBox NAT Network (`SOC-Lab-Net`, `10.10.10.0/24`) for VM-to-SIEM telemetry and Host-Only Adapter (`vboxnet0`, `192.168.56.0/24`) for dashboard access and controlled attack simulation.
2. **Wazuh SIEM Deployment:** Imported official Wazuh OVA (`wazuh-server`) and verified dashboard access.
3. **Agent Onboarding:** Installed `wazuh-agent` on `Target-Ubuntu` (`10.10.10.4`), pointed to manager `10.10.10.3`, and confirmed `Active` status.
4. **Custom Correlation Rule (`100010`):** Created a Level 10 rule in [local_rules.xml](./configs/local_rules.xml) correlating 5+ `Rule 5710` (`sshd: Attempt to login using a non-existent user`) events from the same source IP within 60 seconds, mapped to MITRE ATT&CK `T1110.001` (Password Guessing).
5. **Automated Active Response:** Configured `firewall-drop` in [active-response.conf](./configs/active-response.conf) with a 120-second timeout triggered on Rule `100010`.

---

## Verification & Evidence

- **Wazuh Dashboard Online:**  
  ![Wazuh Dashboard](./screenshots/01-wazuh-dashboard.png)

- **Endpoint Agent Active (`target-ubuntu`):**  
  ![Wazuh Agent Active](./screenshots/02-wazuh-agent-active.png)

- **Baseline SSH Brute-Force Detection (Rule `5710`):**  
  ![Rule 5710 Alert](./screenshots/03-rule-5710-alert.png)

- **Custom Correlation (`100010`, Level 10) & Firewall-Drop Active Response (`651` / `652`):**  
  ![Custom Rule and Active Response](./screenshots/04-custom-rule-active-response.png)

### Observed Alert Telemetry (`alerts.log`)
- `11:38:18 UTC`: `Rule 100010 (level 10)` fired for `target-ubuntu` (`10.10.10.4`) on source IP `192.168.56.1` (`srcuser: hacker`).
- `11:38:18 UTC`: `Rule 651` (`Host Blocked by firewall-drop Active Response`) executed `add` command for `192.168.56.1`.
- `11:40:19 UTC`: `Rule 652` (`Host Unblocked by firewall-drop Active Response`) automatically unblocked `192.168.56.1` after the 120-second timeout.
