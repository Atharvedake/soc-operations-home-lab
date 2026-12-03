# Module 04: Incident Response Ticketing & Help Desk Workflow (Docker + osTicket)

## Objective
Containerize and operate an **osTicket** incident intake and help desk system using Docker Compose (`osticket-app` + `mariadb:10.11`) to simulate corporate SOC alert triage, severity/SLA tagging, and structured **NIST SP 800-61** Incident Response tracking for lab incidents (`INC-001` and `INC-002`).

---

## Implementation Steps
1. **Containerized Deployment:**
   - Deployed `osticket-app` (`http://localhost:8080`, Staff Control Panel `/scp`) backed by `mariadb:10.11` (`osticket-db`) using Docker Compose ([docker-compose.yml](./configs/docker-compose.yml) template).
   - Verified healthy container status (`Up`, port `8080->80/tcp`).
2. **Incident Intake & NIST IR Triage:**
   - **Ticket `#803941` (`INC-001`, High, Closed/Resolved):** Logged SSH Brute Force (`Wazuh Rule 100010`) and Nmap Recon (`Suricata Rule 86601`) against `Target-Ubuntu`, documenting `firewall-drop` containment and Apache2 hardening.
   - **Ticket `#363307` (`INC-002`, High, Open):** Logged Windows RDP Brute Force (`4625` → `4624` + `4672`) against `WinServer-DC` with `Default SLA`, MITRE ATT&CK tags (`T1110.001`, `T1021.001`, `T1078`), and active containment/recovery plan.

---

## NIST IR Lifecycle & SLA Matrix

| Severity | Example Lab Incident | Target Initial Triage | NIST IR Stages Tracked |
| :--- | :--- | :--- | :--- |
| **High** | `INC-001` (SSH Brute Force + Recon), `INC-002` (RDP 4625 → 4624 + 4672) | `Default SLA` (Immediate Triage) | Detection & Analysis → Containment → Eradication → Recovery |

---

## Verification & Evidence

- **osTicket Incident Queue (`INC-001` Closed & `INC-002` Open):**  
  ![osTicket Ticket Queue](./screenshots/01-osticket-ticket-queue.png)

- **Detailed NIST IR Triage View (`Ticket #363307` / `INC-002`):**  
  ![osTicket NIST IR Triage](./screenshots/02-osticket-nist-ir-triage.png)

- **Running Docker Containers (`osticket-app` Healthy & `osticket-db`):**  
  ![Docker Containers](./screenshots/03-docker-containers.png)
