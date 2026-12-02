# Module 03: Network Traffic Analysis & IDS/IPS Threat Hunting (Suricata, Wireshark, Zeek)

## Objective
Deploy Suricata IDS on `Target-Ubuntu` (`enp0s8`), forward `eve.json` alerts into Wazuh SIEM, capture live reconnaissance and simulated C2/DNS exfiltration traffic (`soc-lab.capture.pcap`), and hunt network indicators using Wireshark display filters and Zeek logs.

---

## Implementation Steps
1. **Suricata IDS Setup (`Target-Ubuntu`):**
   - Configured Suricata 8.0.3 on interface `enp0s8` (`192.168.56.102/24`), updated Emerging Threats rules via `suricata-update`, and added custom detection signatures in [local.rules](./rules/local.rules).
2. **SIEM Integration:**
   - Added `/var/log/suricata/eve.json` (`log_format: json`) to `wazuh-agent` (`ossec.conf`) so Suricata alerts appear natively in Wazuh (`Rule 86601`).
3. **Packet Capture & Threat Simulation (`Host Kali` → `192.168.56.102`):**
   - Captured live traffic on `vboxnet0` into [soc-lab.capture.pcap](./pcaps/soc-lab.capture.pcap) while executing Nmap SYN scans (`-sS`), simulated HTTP C2 beaconing (`User-Agent: Evil-C2-Beacon/1.0` to `/beacon`), and simulated suspicious DNS subdomain queries (`a1b2c3d4e5f6-exfil-chunk01.lab-c2.local`).
4. **Wireshark & Zeek Forensics:**
   - Isolated Nmap SYN scan packets (`tcp.window_size == 1024`), HTTP C2 beacons, and DNS queries in Wireshark using:
     ```text
     (http.request && ip.dst == 192.168.56.102) || dns || (tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size == 1024)
     ```
   - Parsed the PCAP offline with `zeek -r soc-lab.capture.pcap` to extract structured [conn.log](./pcaps/conn.log), [http.log](./pcaps/http.log), and [dns.log](./pcaps/dns.log) telemetry.

---

## Verification & Evidence

- **Suricata `eve.json` Alerts (`ET SCAN Possible Nmap User-Agent Observed`):**  
  ![Suricata EVE Alerts](./screenshots/01-suricata-eve-alerts.png)

- **Suricata Alerts Ingested into Wazuh SIEM (`Rule 86601`):**  
  ![Wazuh Suricata Dashboard](./screenshots/02-wazuh-suricata-dashboard.png)

- **Wireshark Deep Packet Inspection (SYN Scan `Win=1024`, HTTP `Evil-C2-Beacon/1.0`, DNS Query):**  
  ![Wireshark PCAP Analysis](./screenshots/03-wireshark-pcap-analysis.png)

- **Zeek Structured Log Extraction (`http.log` & `dns.log`):**  
  ![Zeek Logs](./screenshots/04-zeek-logs.png)
