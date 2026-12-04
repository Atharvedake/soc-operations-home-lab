# Active Directory IAM Lab Setup Script (WinServer-DC - soclab.local)

# 1. Enable User Account Management Auditing
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable

# 2. Create Organizational Units (OUs)
New-ADOrganizationalUnit -Name "SOC_Lab_Org" -Path "DC=soclab,DC=local" -ProtectedFromAccidentalDeletion $false
New-ADOrganizationalUnit -Name "IT_Admins" -Path "OU=SOC_Lab_Org,DC=soclab,DC=local"
New-ADOrganizationalUnit -Name "SOC_Analysts" -Path "OU=SOC_Lab_Org,DC=soclab,DC=local"
New-ADOrganizationalUnit -Name "Finance_Users" -Path "OU=SOC_Lab_Org,DC=soclab,DC=local"
New-ADOrganizationalUnit -Name "Security_Groups" -Path "OU=SOC_Lab_Org,DC=soclab,DC=local"

# 3. Create RBAC Security Groups
New-ADGroup -Name "GRP_SOC_Tier1" -GroupScope Global -GroupCategory Security -Path "OU=Security_Groups,OU=SOC_Lab_Org,DC=soclab,DC=local"
New-ADGroup -Name "GRP_Helpdesk_PasswordReset" -GroupScope Global -GroupCategory Security -Path "OU=Security_Groups,OU=SOC_Lab_Org,DC=soclab,DC=local"
New-ADGroup -Name "GRP_Finance_Staff" -GroupScope Global -GroupCategory Security -Path "OU=Security_Groups,OU=SOC_Lab_Org,DC=soclab,DC=local"

# 4. Create Users & Assign Least-Privilege Security Groups (Event IDs 4720 & 4728)
$pass = ConvertTo-SecureString "SocUser@2026!" -AsPlainText -Force
New-ADUser -Name "Atharv SOC" -SamAccountName "atharv.soc" -UserPrincipalName "atharv.soc@soclab.local" -Path "OU=SOC_Analysts,OU=SOC_Lab_Org,DC=soclab,DC=local" -AccountPassword $pass -Enabled $true
New-ADUser -Name "Rahul Helpdesk" -SamAccountName "rahul.helpdesk" -UserPrincipalName "rahul.helpdesk@soclab.local" -Path "OU=IT_Admins,OU=SOC_Lab_Org,DC=soclab,DC=local" -AccountPassword $pass -Enabled $true
New-ADUser -Name "Priya Finance" -SamAccountName "priya.finance" -UserPrincipalName "priya.finance@soclab.local" -Path "OU=Finance_Users,OU=SOC_Lab_Org,DC=soclab,DC=local" -AccountPassword $pass -Enabled $true

Add-ADGroupMember -Identity "GRP_SOC_Tier1" -Members "atharv.soc"
Add-ADGroupMember -Identity "GRP_Helpdesk_PasswordReset" -Members "rahul.helpdesk"
Add-ADGroupMember -Identity "GRP_Finance_Staff" -Members "priya.finance"

# 5. Enforce Password Complexity & Account Lockout Policy
Set-ADDefaultDomainPasswordPolicy -Identity "soclab.local" -LockoutThreshold 5 -LockoutDuration "00:15:00" -LockoutObservationWindow "00:15:00" -MinPasswordLength 10 -ComplexityEnabled $true
