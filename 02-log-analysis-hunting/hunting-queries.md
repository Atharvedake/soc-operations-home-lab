# Multi-SIEM Threat Hunting Queries Reference

Reference hunting queries for the lab scenarios executed in Modules 01–03, translated across **Wazuh DQL**, **Splunk SPL**, **Microsoft Sentinel KQL**, and **Sigma**.

> **Note:** Wazuh DQL queries were executed directly in this lab environment. Splunk SPL, Sentinel KQL, and Sigma snippets are provided as portable equivalents for enterprise SOC workflows.

---

## 1. SSH Brute Force Targeting Non-Existent Users (`T1110.001`)

- **Wazuh DQL (Executed in Lab):**
  ```text
  rule.id: ("5710" OR "100010") AND agent.name: "target-ubuntu"
  ```
- **Splunk SPL (Equivalent):**
  ```spl
  index=linux sourcetype=linux_secure "Invalid user"
  | stats count values(user) as targeted_users min(_time) as first_seen max(_time) as last_seen by src_ip, host
  | where count >= 5
  | sort - count
  ```
- **Microsoft Sentinel KQL (Equivalent):**
  ```kql
  Syslog
  | where ProcessName startswith "sshd" and SyslogMessage has "Invalid user"
  | extend SrcIP = extract(@"from ([0-9\.]+)", 1, SyslogMessage)
  | summarize FailedAttempts = count(), Users = make_set(extract(@"Invalid user (\S+)", 1, SyslogMessage)) by SrcIP, Computer, bin(TimeGenerated, 5m)
  | where FailedAttempts >= 5
  ```

---

## 2. Windows Brute Force Followed by Privileged Remote Logon (`4625` → `4624` + `4672`)

- **Wazuh DQL (Executed in Lab):**
  ```text
  rule.id: ("60122" OR "92657" OR "67028") AND agent.name: "winserver-dc"
  ```
- **Splunk SPL (Equivalent):**
  ```spl
  index=wineventlog EventCode IN (4625, 4624, 4672)
  | stats count(eval(EventCode=4625)) as failed_logons, count(eval(EventCode=4624)) as success_logons, count(eval(EventCode=4672)) as admin_privs by TargetUserName, IpAddress, host
  | where failed_logons >= 5 AND success_logons >= 1
  ```
- **Microsoft Sentinel KQL (Equivalent):**
  ```kql
  SecurityEvent
  | where EventID in (4625, 4624, 4672)
  | summarize Failed = countif(EventID == 4625), Success = countif(EventID == 4624), AdminPriv = countif(EventID == 4672) by TargetUserName, IpAddress, Computer, bin(TimeGenerated, 10m)
  | where Failed >= 5 and Success >= 1
  ```

---

## 3. Web Directory / Nmap NSE Scanning Detection (`T1595.002` / `T1595.003`)

- **Wazuh DQL (Executed in Lab):**
  ```text
  rule.id: "100012" OR rule.groups: "suricata"
  ```
- **Sigma Rule (Portable Detection Format):**
  ```yaml
  title: Nmap Scripting Engine User-Agent in Web Logs
  status: experimental
  logsource:
    category: webserver
  detection:
    selection:
      cs-user-agent|contains: 'Nmap Scripting Engine'
    condition: selection
  level: medium
  tags:
    - attack.reconnaissance
    - attack.t1595.002
  ```
