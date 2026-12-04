# Module 07: Phishing Email Investigation & Python IOC Automation

## Objective
Perform Tier 1 SOC phishing email forensics on a simulated spear-phishing message ([suspicious-invoice-phish.eml](./samples/suspicious-invoice-phish.eml)), automate header and indicator extraction using Python ([analyze_eml.py](./scripts/analyze_eml.py)), map adversary techniques to MITRE ATT&CK (`T1566.001`, `T1566.002`, `T1036`), and document findings in a formal 13-section SOC Incident Investigation Report.

---

## Investigation Workflow
1. **Authentication Verification (`Authentication-Results`):**
   - Identified **`spf=fail`**, **`dkim=none`**, and **`dmarc=fail (p=REJECT dis=NONE)`** for originating IP `198.51.100.42`.
2. **Sender & Domain Spoofing Analysis:**
   - Detected lookalike typosquatted `From` domain (`micr0soft-support.example`) mismatched against `Reply-To` (`proton-relay-fake.example`) and `Return-Path` (`vps-bulk-mailer.example`).
3. **Python Automation ([analyze_eml.py](./scripts/analyze_eml.py)):**
   - Extracted originating relay IPs, flagged deceptive HTML `<a href>` anchor spoofing (`https://login.microsoftonline.com/...` redirecting to `http://login-verify-session.example/...`), and computed the `SHA256` hash (`89c827dbc421b049451b45042df6dcecf33f494c2feb09f77f5f12eed5eec470`) of attachment `Invoice_Urgent_98412.html`.
4. **Incident Reporting:**
   - Documented full IOC table, timeline, containment, and gateway hardening recommendations in [INC-003-Phishing-Email-Investigation.md](./reports/INC-003-Phishing-Email-Investigation.md).

---

## Verification & Evidence

- **Automated Phishing Header & IOC Triage Output (`analyze_eml.py`):**  
  ![Phishing Triage Script Output](./screenshots/01-phishing-triage-script.png)
