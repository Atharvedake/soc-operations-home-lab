# Module 06: Splunk Enterprise Threat Hunting (SPL & Dashboards)

## Objective
Deploy **Splunk Enterprise (`10.6.2.5`)** via Docker (`splunk/splunk:latest`), ingest real Zeek telemetry ([zeek-lab-events.json](./data/zeek-lab-events.json)) generated from `soc-lab.capture.pcap`, execute **SPL (Search Processing Language)** threat hunting queries using `eval`, `coalesce`, and `stats`, and build a custom **`soc_splunk_threat_hunting`** dashboard.

---

## Implementation Steps
1. **Splunk Container Deployment:**
   - Launched `splunk/splunk:latest` on port `8000` (`http://localhost:8000`).
2. **Telemetry Ingestion (`_json`):**
   - Uploaded 27 structured Zeek events (`conn`, `http`, `dns`) into index `main`.
3. **SPL Threat Hunting Queries Executed:**
   - **Port Scan & Connection State Hunt (`conn.log`):**
     ```spl
     source="zeek-lab-events.json" zeek_log="conn"
     | stats count by id_orig_h, id_resp_h, id_resp_p, proto, conn_state
     | sort - count
     ```
   - **HTTP C2 Beacon & Suspicious DNS Exfiltration Hunt (`http.log` + `dns.log`):**
     ```spl
     source="zeek-lab-events.json" (zeek_log="http" OR zeek_log="dns")
     | eval indicator=coalesce(user_agent, query)
     | stats count by zeek_log, id_orig_h, id_resp_h, id_resp_p, indicator
     ```
4. **Splunk Dashboard Creation:**
   - Saved visualizations into the custom **`soc_splunk_threat_hunting`** dashboard tracking connection distribution and C2/DNS indicators.

---

## Verification & Evidence

- **SPL Threat Hunting (`Evil-C2-Beacon/1.0` & `a1b2c3d4e5f6-exfil-chunk01.lab-c2.local`):**  
  ![Splunk SPL Hunting](./screenshots/01-splunk-spl-hunting.png)

- **Custom Splunk Dashboard (`soc_splunk_threat_hunting`):**  
  ![Splunk SOC Dashboard](./screenshots/02-splunk-soc-dashboard.png)
