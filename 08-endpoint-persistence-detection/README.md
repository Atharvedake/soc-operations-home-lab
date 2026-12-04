# Module 08: Advanced Endpoint Attack & Persistence Detection (Sysmon + Wazuh)

## Objective
Simulate and detect high-value post-exploitation techniques on Windows Server 2022 (`winserver-dc`) using **Sysmon64** (`Event ID 1` & `Event ID 13`) and **Wazuh Detection Engineering** ([endpoint_persistence_rules.xml](./configs/endpoint_persistence_rules.xml)):
- **Encoded PowerShell Execution (`T1059.001`)** — `Rule 92057` (Level 12) + `Rule 100020`
- **Scheduled Task Persistence (`T1053.005`)** — `Rule 100021` (Level 10) + `TaskScheduler/Operational` (`106`/`141`)
- **Registry Run Key Persistence (`T1547.001`)** — `Rule 100022` (Level 12, chained onto Level-0 baseline `Rule 92300`)

---

## Key Detection Engineering Lesson
In Wazuh's default ruleset (`0860-sysmon_id_13.xml`), `Rule 92300` (`level="0"`) already evaluates `CurrentVersion\Run` under `Sysmon Event ID 13` (`61615`). Chaining `Rule 100022` directly onto `<if_sid>92300</if_sid>` escalates Registry Run key modifications into a **Level 12 High-Severity Alert** without modifying vendor rulesets.

Full investigation documented in [INC-004-Endpoint-Persistence-EncodedPS.md](./reports/INC-004-Endpoint-Persistence-EncodedPS.md).

---

## Verification & Evidence

- **Wazuh SIEM Alerts (`Rule 100022` Registry Run Key, `Rule 100021` Scheduled Task, `Rule 92057` Encoded PowerShell):**  
  ![Endpoint Persistence Alerts](./screenshots/01-endpoint-persistence-alerts.png)

- **Sysmon Event ID 13 Document Details (`HKLM\...\CurrentVersion\Run\SOCLabTest`):**  
  ![Registry Run Key Alert Details](./screenshots/02-persistence-alert-detail.png)
