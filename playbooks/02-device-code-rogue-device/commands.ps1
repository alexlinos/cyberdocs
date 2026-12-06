<#
.SYNOPSIS
    PB-02 runbook: Hunt and evict rogue Entra ID devices from Device Code phishing (War Game #02).
.DESCRIPTION
    Matches playbooks/02-device-code-rogue-device/README.md. Run one section at a time.
    State-changing commands are commented out; uncomment deliberately and log the timestamp.
.NOTES
    Modules: Microsoft.Graph, Microsoft.Graph.Beta.Reports, ExchangeOnlineManagement
    Requires Entra ID P1/P2 for sign-in log API queries; Directory.AccessAsUser.All + Cloud Device/Intune/Global Admin role for delegated Remove-MgDevice.
    Test in a non-production tenant first.
#>

# ==============================================================================
# 0. CONNECT & SET SCOPE
# ==============================================================================
$TargetUPN = "user@contoso.com"   # optional: focus on one affected user
$Lookback  = (Get-Date).ToUniversalTime().AddDays(-14).ToString("yyyy-MM-ddTHH:mm:ssZ")

Connect-MgGraph -Scopes "Device.ReadWrite.All", "Directory.AccessAsUser.All", "User.ReadWrite.All", "UserAuthenticationMethod.ReadWrite.All", "AuditLog.Read.All", "Directory.Read.All", "DelegatedPermissionGrant.ReadWrite.All"

# ==============================================================================
# 1. HUNT ROGUE ENTRA DEVICES (TENANT-WIDE)
# ==============================================================================
$suspectBuilds = @("10.0.19041.928", "10.0.19045.2006", "10.0.19045.0", "10.0.26100")

$devices = Get-MgDevice -All -Property Id,DeviceId,DisplayName,OperatingSystem,OperatingSystemVersion,TrustType,ApproximateLastSignInDateTime,RegistrationDateTime,PhysicalIds,IsManaged,IsCompliant
$rogueCandidates = $devices | Where-Object {
    $_.DisplayName -match '^MH-[0-9A-F]{16}$' -or
    $_.OperatingSystemVersion -in $suspectBuilds -or
    ($_.TrustType -eq 'AzureAd' -and $_.OperatingSystem -eq 'Windows' -and (-not $_.PhysicalIds -or $_.PhysicalIds.Count -eq 0))
}

$rogueCandidates | Select-Object DisplayName, Id, DeviceId, TrustType, OperatingSystemVersion, IsManaged, IsCompliant, RegistrationDateTime, ApproximateLastSignInDateTime |
    Sort-Object RegistrationDateTime -Descending | Format-Table -AutoSize

# ==============================================================================
# 2. HUNT DEVICE CODE SIGN-INS & HUNTRESS DATACENTER IPs
# ==============================================================================
$huntressIPs = @("181.214.147.42", "92.62.251.249", "37.252.11.196", "146.103.38.149", "193.109.193.166")

$dcSignIns = Get-MgBetaAuditLogSignIn -Filter "createdDateTime ge $Lookback" -All |
    Where-Object { $_.AuthenticationProtocol -eq 'deviceCode' }
$dcSignIns | Select-Object CreatedDateTime, UserPrincipalName, AppDisplayName, IpAddress, @{n='Error';e={$_.Status.ErrorCode}}, @{n='City';e={$_.Location.City}} |
    Format-Table -AutoSize

# Check both interactive and non-interactive sign-ins from the 5 published datacenter IPs
$ipHits = foreach ($ip in $huntressIPs) {
    Get-MgBetaAuditLogSignIn -Filter "createdDateTime ge $Lookback and ipAddress eq '$ip' and signInEventTypes/any(t: t eq 'interactiveUser' or t eq 'nonInteractiveUser')" -All |
        Select-Object CreatedDateTime, UserPrincipalName, IpAddress, AppDisplayName, UserAgent, @{n='EventTypes';e={$_.SignInEventTypes -join ','}}, @{n='Error';e={$_.Status.ErrorCode}}
}
$ipHits | Sort-Object CreatedDateTime -Descending | Format-Table -AutoSize

# ==============================================================================
# 3. EVICT IN EXACT ORDER (1. DELETE DEVICE -> 2. REVOKE -> 3. RESET -> 4. AUDIT)
# ==============================================================================
# Step 1: Delete the confirmed rogue device object by its Directory Object Id (invalidates PRT)
# Remove-MgDevice -DeviceId "<DirectoryObjectId-From-Section-1>"

# Step 2: Revoke user refresh tokens / sessions
# Revoke-MgUserSignInSession -UserId $TargetUPN

# Step 3: Disable / reset password (if cloud-only; for hybrid AD, disable & reset in AD first, then run Start-ADSyncSyncCycle -PolicyType Delta on the Entra Connect Sync server)
# Update-MgUser -UserId $TargetUPN -AccountEnabled:$false

# Step 4: Audit MFA methods & OAuth consents (also run Get-InboxRule -Mailbox $TargetUPN -IncludeHidden in Exchange)
Get-MgUserAuthenticationMethod -UserId $TargetUPN |
    Select-Object @{n='Type';e={$_.AdditionalProperties.'@odata.type' -replace '^#microsoft\.graph\.|AuthenticationMethod$',''}}, @{n='Detail';e={(@($_.AdditionalProperties.displayName, $_.AdditionalProperties.phoneNumber, $_.AdditionalProperties.deviceTag) | Where-Object { $_ }) -join ' / '}}, Id |
    Format-Table -AutoSize
Get-MgUserOauth2PermissionGrant -UserId $TargetUPN -All | Select-Object Id, ClientId, Scope | Format-Table -AutoSize
# Also check user app role assignments and tenant-wide admin consents:
# Get-MgUserAppRoleAssignment -UserId $TargetUPN -All | Select-Object ResourceDisplayName, CreatedDateTime
# Get-MgOauth2PermissionGrant -Filter "consentType eq 'AllPrincipals'" -All | Select-Object Id, ClientId, Scope

# Exchange persistence check:
# Connect-ExchangeOnline
# Get-InboxRule -Mailbox $TargetUPN -IncludeHidden | Select-Object Name, Enabled, MarkAsRead, MoveToFolder, DeleteMessage, ForwardTo, ForwardAsAttachmentTo, RedirectTo
# Get-Mailbox -Identity $TargetUPN | Select-Object ForwardingSmtpAddress, ForwardingAddress, DeliverToMailboxAndForward
