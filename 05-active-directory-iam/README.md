# Module 05: Active Directory Identity & Access Management (IAM) Lab

## Objective
Deploy an enterprise **Active Directory Domain Controller (`soclab.local`)** on Windows Server 2022, provision structured Organizational Units (OUs) and Security Groups, enforce Principle of Least Privilege via **RBAC delegation**, harden authentication using **Account Lockout & Password Policies**, and monitor AD identity events in **Wazuh SIEM**.

---

## Implementation Steps
1. **AD DS Forest Promotion:** Installed `AD-Domain-Services` and promoted `WinServer-DC` to Domain Controller for `soclab.local` (`SOCLAB`).
2. **OU & Security Group Architecture ([ad-iam-setup.ps1](./docs/ad-iam-setup.ps1)):**
   - Created `SOC_Lab_Org` with isolated child OUs: `IT_Admins`, `SOC_Analysts`, `Finance_Users`, and `Security_Groups`.
   - Provisioned role-based users (`atharv.soc`, `rahul.helpdesk`, `priya.finance`) and assigned them to `GRP_SOC_Tier1`, `GRP_Helpdesk_PasswordReset`, and `GRP_Finance_Staff`.
3. **Least Privilege RBAC Delegation (`dsa.msc`):**
   - Delegated **"Reset user passwords and force password change at next logon"** on the `Finance_Users` OU exclusively to `GRP_Helpdesk_PasswordReset`, preventing privilege escalation across `IT_Admins` or `Domain Admins`.
4. **Brute-Force Defense & SIEM Verification:**
   - Enforced domain policy (`LockoutThreshold: 5`, `LockoutDuration: 15m`, `MinPasswordLength: 10`).
   - Simulated 6 failed NTLM/RDP authentication attempts against `SOCLAB\priya.finance`; verified account lockout (`LockedOut: True`, Event ID `4740`), Windows Security audit logs (`4720`, `4728`, `4740`), and live Wazuh SIEM alerts:
     - `Rule 60122` (Level 5): Logon failures (`4625`)
     - `Rule 60115` (Level 9): `User account locked out (multiple login errors)` (`4740`)
     - `Rule 100011` (Level 10): `Custom Correlation: Windows RDP/Logon Brute Force (5+ Event 4625 in 60s)`

---

## Verification & Evidence

- **Active Directory OUs & RBAC Security Groups (`dsa.msc`):**  
  ![AD OUs and RBAC Groups](./screenshots/01-ad-ous-groups-rbac.png)

- **Domain Lockout Policy, Locked Account (`priya.finance`), & AD Security Events (`4720`, `4728`, `4740`):**  
  ![AD Lockout Policy and PowerShell Verification](./screenshots/02-ad-lockout-policy-powershell.png)

- **Wazuh SIEM Detection (`Rule 100011` Custom Correlation + `Rule 60115` Account Lockout):**  
  ![AD Security Events in Wazuh](./screenshots/03-ad-security-events-wazuh.png)
