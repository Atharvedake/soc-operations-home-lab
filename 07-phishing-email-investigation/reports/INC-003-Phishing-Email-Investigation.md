# SOC INCIDENT INVESTIGATION REPORT — INC-003

## 1. Executive Summary
A simulated spear-phishing email (`suspicious-invoice-phish.eml`) targeting corporate user `priya.finance@soclab-corp.example` was triaged using custom Python email forensics automation ([analyze_eml.py](../scripts/analyze_eml.py)). Investigation confirmed multiple high-confidence phishing indicators: SPF and DMARC failures (`spf=fail`, `dmarc=fail`), missing DKIM signature (`dkim=none`), lookalike typosquatted sender domain (`micr0soft-support.example`), `From` vs. `Reply-To`/`Return-Path` domain mismatches, deceptive HTML anchor spoofing (`login.microsoftonline.com` redirecting to `http://login-verify-session.example`), and an HTML attachment stub (`Invoice_Urgent_98412.html`).

---

## 2. Incident Overview
| Field | Details |
| :--- | :--- |
| **Incident ID** | `INC-003` |
| **Classification** | Phishing / Brand Impersonation & Credential Harvesting |
| **Severity** | **High** (Targeted Credential Phish + HTML Smuggling Pattern) |
| **Status** | Contained / Documented (Controlled Safe Lab Sample) |
| **Analyst** | Atharv Edake |

---

## 3. Alert Information
- **Source:** Simulated Phishing Intake / User Reported Email (`suspicious-invoice-phish.eml`)
- **Primary Triggers:**
  - `Authentication-Results`: `spf=fail`, `dkim=none`, `dmarc=fail (p=REJECT dis=NONE)`
  - Automated header & body triage via `analyze_eml.py`

---

## 4. Affected Assets
| Asset / Account | Role | Context |
| :--- | :--- | :--- |
| `priya.finance@soclab-corp.example` | Targeted User | Finance department mailbox targeted by fake Microsoft 365 alert & invoice |
| `mail-gw01.soclab-corp.example` (`203.0.113.10`) | Mail Gateway | Received message from external IP `198.51.100.42` |

---

## 5. Technical Investigation
1. **Header & Authentication Analysis (`SPF` / `DKIM` / `DMARC`):**
   - `Authentication-Results` recorded **`spf=fail`** (IP `198.51.100.42` not authorized for `micr0soft-support.example`), **`dkim=none`**, and **`dmarc=fail (p=REJECT dis=NONE)`**.
2. **Sender & Routing Spoofing:**
   - Display name impersonated `"Microsoft 365 Security"`, while the sender domain used digit substitution (`0` for `o` in `micr0soft-support.example`).
   - `From` (`micr0soft-support.example`), `Reply-To` (`proton-relay-fake.example`), and `Return-Path` (`vps-bulk-mailer.example`) belonged to three unrelated domains.
   - `X-Mailer: PHPMailer 6.5.0` and `Received` hop `198.51.100.42` indicate automated external bulk-mailer origin.
3. **Payload & Link Analysis:**
   - HTML body displayed `https://login.microsoftonline.com/common/oauth2/verify` while the actual `<a href>` target redirected to `http://login-verify-session.example/o365/auth?user=priya.finance`.
   - Attached `Invoice_Urgent_98412.html` (`151` bytes, `SHA256: 89c827dbc421b049451b45042df6dcecf33f494c2feb09f77f5f12eed5eec470`) — verified benign lab stub.

---

## 6. Evidence and Observations
| Timestamp (UTC) | Source | Observation | Significance |
| :--- | :--- | :--- | :--- |
| `2026-12-04 12:10:38` | Email Header (`Date`) | `Subject: [ACTION REQUIRED] Unusual Sign-In Activity & Pending Invoice #INV-98412` | Social engineering urgency lure |
| `2026-12-04 12:10:40` | `Received` / `X-Originating-IP` | Originated from `198.51.100.42` (`vps-bulk-mailer.example`) via `PHPMailer 6.5.0` | Untrusted external VPS sender |
| `2026-12-04 12:10:42` | `Authentication-Results` | `spf=fail`, `dkim=none`, `dmarc=fail` | Message failed sender authentication |
| `2026-12-04 12:10:42` | `analyze_eml.py` Body Scan | Anchor link spoofing + `Invoice_Urgent_98412.html` extracted | Credential harvesting + attachment lure |

---

## 7. IOC Analysis
| Indicator (IOC) | Type | Context | Confidence |
| :--- | :--- | :--- | :--- |
| `198.51.100.42` | IPv4 Address (TEST-NET-2 Lab) | Originating sender IP in `Received` and `X-Originating-IP` | High |
| `micr0soft-support.example` | Domain | Typosquatted `From` domain impersonating Microsoft | High |
| `proton-relay-fake.example` | Domain | Mismatched `Reply-To` drop domain | High |
| `vps-bulk-mailer.example` | Domain | Mismatched `Return-Path` / `HELO` domain | High |
| `http://login-verify-session.example/o365/auth?user=priya.finance` | URL | Deceptive credential harvesting link behind spoofed anchor text | High |
| `89c827dbc421b049451b45042df6dcecf33f494c2feb09f77f5f12eed5eec470` | SHA256 Hash | `Invoice_Urgent_98412.html` attachment hash | High |

---

## 8. MITRE ATT&CK Mapping
| Tactic | Technique | ID | Supporting Evidence | Confidence |
| :--- | :--- | :--- | :--- | :--- |
| Initial Access | Phishing: Spearphishing Attachment | `T1566.001` | Attached `Invoice_Urgent_98412.html` in MIME payload | High |
| Initial Access | Phishing: Spearphishing Link | `T1566.002` | Spoofed anchor href targeting `http://login-verify-session.example/...` | High |
| Resource Development / Defense Evasion | Masquerading | `T1036` | Display name `"Microsoft 365 Security"` + `micr0soft-support.example` | High |

---

## 9. Risk and Severity Assessment
- **Severity:** **High** — Combines credential harvesting lure with an HTML attachment and failed SPF/DMARC checks targeting a Finance user.
- **Business Impact:** **None (Simulated Lab Artifact)** — Triaged offline prior to any user interaction.

---

## 10. Root Cause Analysis
- Mail gateway evaluated DMARC (`dmarc=fail`, `p=REJECT`) with disposition `dis=NONE`, allowing the spoofed message to reach inspection rather than rejecting at the perimeter.

---

## 11. Recommended Actions
1. **Containment:** Quarantine and purge `Message-ID <20261204121038.88421@vps-bulk-mailer.example>` across all corporate mailboxes; block `198.51.100.42` and sender/URL domains at the Secure Email Gateway (SEG) and web proxy.
2. **Eradication & Recovery:** Verify via proxy/IdP logs whether `priya.finance` clicked the link or authenticated; force password/session reset if interaction occurred.
3. **Telemetry Gaps:** Live SEG quarantine logs, proxy click-through logs, and external VirusTotal/AbuseIPDB API lookups were `Not provided` (safe offline RFC-reserved sample).

---

## 12. Detection and Prevention Improvements
- Enforce strict DMARC `p=reject` enforcement at the mail gateway (`dis=REJECT`).
- Add external-sender warning banners and HTML-attachment blocking/sandboxing rules.
- Integrate automated `.eml` IOC extraction (`analyze_eml.py`) with VirusTotal/AbuseIPDB enrichment during Tier 1 intake.

---

## 13. Conclusion
Header authentication failures (`SPF`/`DKIM`/`DMARC`), multi-domain spoofing (`From` vs. `Reply-To`/`Return-Path`), deceptive HTML link redirection, and attachment hashing were successfully extracted and documented in a standardized SOC report.
