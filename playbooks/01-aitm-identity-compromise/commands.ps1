<#
.SYNOPSIS
    PB-01 runbook: PowerShell for the First 60 Minutes BEC Playbook (War Game #01).
.DESCRIPTION
    Same order as README.md. Run one section at a time; this is not a script to run top to bottom.
    Anything that changes state is commented out. Uncomment it deliberately and log the time in your action log.
.NOTES
    Modules: Microsoft.Graph, ExchangeOnlineManagement, Hawk
      Install-Module Microsoft.Graph, ExchangeOnlineManagement, Hawk -Scope CurrentUser
    Test in a non-production tenant first.
#>

# ==============================================================================
# 0. SET THE TARGET
# ==============================================================================
$UPN    = "user@contoso.com"     # the compromised user
$Since  = (Get-Date).AddHours(-24)
$OutDir = "C:\IR\$(Get-Date -Format yyyyMMdd-HHmm)"
New-Item -ItemType Directory -Force $OutDir | Out-Null

# ==============================================================================
# 1. CONFIRM IT: message trace, exported (this is your notification list later)
# ==============================================================================
Connect-ExchangeOnline

$trace = Get-MessageTraceV2 -SenderAddress $UPN -StartDate $Since -EndDate (Get-Date) -ResultSize 5000
$trace | Select-Object Received, SenderAddress, RecipientAddress, Subject, Status |
    Export-Csv "$OutDir\message-trace.csv" -NoTypeInformation
$trace | Group-Object Subject | Sort-Object Count -Descending | Select-Object Count, Name -First 10

# ==============================================================================
# 3. LOCK THE DOOR
# ==============================================================================
# --- Hybrid: run on the Entra Connect server AFTER disabling the user in AD ---
# Start-ADSyncSyncCycle -PolicyType Delta

Connect-MgGraph -Scopes "User.ReadWrite.All", "UserAuthenticationMethod.ReadWrite.All", "AuditLog.Read.All", "Directory.Read.All", "DelegatedPermissionGrant.ReadWrite.All"

# Block sign-in (cloud-only users; for synced users, disable in AD, or the next sync undoes this)
# Update-MgUser -UserId $UPN -AccountEnabled:$false

# Revoke refresh tokens = the "Revoke sessions" button
# Revoke-MgUserSignInSession -UserId $UPN

# List MFA methods: look for anything the user doesn't recognize, and record it before removing it in the portal
Get-MgUserAuthenticationMethod -UserId $UPN |
    Select-Object @{n = 'Type'; e = { $_.AdditionalProperties.'@odata.type' -replace '^#microsoft\.graph\.|AuthenticationMethod$', '' } }, @{n = 'Detail'; e = { (@($_.AdditionalProperties.displayName, $_.AdditionalProperties.phoneNumber, $_.AdditionalProperties.deviceTag) | Where-Object { $_ }) -join ' / ' } }, Id |
    Format-Table -AutoSize
# "Require re-register multifactor authentication" is done in the portal: Users > user > Authentication methods

# ==============================================================================
# 4. READ THE LOGS (interactive sign-ins only; check non-interactive in the portal)
# ==============================================================================
$signins = Get-MgAuditLogSignIn -Filter "userPrincipalName eq '$UPN'" -Top 500
$signins | Select-Object CreatedDateTime, IPAddress, ClientAppUsed, AppDisplayName,
    @{n = 'City'; e = { $_.Location.City } }, @{n = 'State'; e = { $_.Location.State } },
    @{n = 'Error'; e = { $_.Status.ErrorCode } }, @{n = 'Reason'; e = { $_.Status.FailureReason } } |
    Export-Csv "$OutDir\signins.csv" -NoTypeInformation

# Distinct IPs to review: the attacker IPs go into the Named Location (built in the portal)
$signins | Group-Object IPAddress | Sort-Object Count -Descending | Select-Object Count, Name

# Proof the lock held: failed sign-ins with 50057 (account disabled)
$signins | Where-Object { $_.Status.ErrorCode -eq 50057 } | Select-Object CreatedDateTime, IPAddress

# ==============================================================================
# 5. LET HAWK TELL THE STORY (prompts for date range and output folder)
# ==============================================================================
Start-HawkUserInvestigation -UserPrincipalName $UPN
Start-HawkTenantInvestigation
# Read the _Investigate files first.

# ==============================================================================
# 6. CLEAN UP
# ==============================================================================
# Inbox rules, including hidden ones
Get-InboxRule -Mailbox $UPN -IncludeHidden |
    Select-Object Name, Enabled, MarkAsRead, MoveToFolder, DeleteMessage, ForwardTo, RedirectTo, SubjectOrBodyContainsWords

# Remove each malicious rule by name (the episode's were "." and "/")
# Remove-InboxRule -Mailbox $UPN -Identity "." -Confirm:$false
# Remove-InboxRule -Mailbox $UPN -Identity "/" -Confirm:$false

# Forwarding
Get-Mailbox -Identity $UPN |
    Select-Object ForwardingAddress, ForwardingSmtpAddress, DeliverToMailboxAndForward
# Set-Mailbox -Identity $UPN -ForwardingAddress $null -ForwardingSmtpAddress $null -DeliverToMailboxAndForward $false

# Delegates: Full Access, Send As, Send on Behalf
Get-MailboxPermission -Identity $UPN | Where-Object { $_.User -notlike "NT AUTHORITY\SELF" -and -not $_.IsInherited }
Get-RecipientPermission -Identity $UPN | Where-Object { $_.Trustee -notlike "NT AUTHORITY\SELF" }
(Get-Mailbox -Identity $UPN).GrantSendOnBehalfTo

# OAuth consents the user granted
Get-MgUserOauth2PermissionGrant -UserId $UPN -All | Select-Object Id, ClientId, Scope | Format-Table -AutoSize
# Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId "<Id from above>"

# Restricted from sending by outbound spam protection?
Get-BlockedSenderAddress -SenderAddress $UPN
# Remove-BlockedSenderAddress -SenderAddress $UPN

# Re-enable only after the out-of-band call and password reset
# Update-MgUser -UserId $UPN -AccountEnabled:$true

# ==============================================================================
# DONE
# ==============================================================================
# Disconnect-ExchangeOnline -Confirm:$false
# Disconnect-MgGraph
