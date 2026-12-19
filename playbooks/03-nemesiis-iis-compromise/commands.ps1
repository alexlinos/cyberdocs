<#
.SYNOPSIS
    PB-03: NemesIIS (CVE-2026-142748 / CVE-2026-105519) Forensics, Eviction & MachineKey Rotation.
.DESCRIPTION
    Matches playbooks/03-nemesiis-iis-compromise/README.md.
    Sections 1 & 3 are read-only triage/verification commands.
    Section 2 state-changing containment & rotation commands are commented out; run deliberately.
#>

$WebRoot    = "C:\inetpub\wwwroot"
$LogDir     = "C:\inetpub\logs\LogFiles"
$HttpErrDir = "C:\Windows\System32\LogFiles\HTTPERR"
$AspNetTemp = @(
    "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
    "C:\Windows\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files"
)
$LookbackHr = 168  # 7 days

# ==============================================================================
# 1. READ-ONLY FORENSICS & WEB SHELL HUNT (T+10m)
# ==============================================================================

# 1A. Scan IIS W3C logs for NemesIIS exploit syntax (WinSxS default.aspx, (S(...)), (X(...)), /.../, Unicode quotes/breaks) & machineKey hits
#     Do NOT filter to HTTP 200 only: HTTP 500 can still mean the injected code executed.
$nemesPattern = '\.\.\.|%E2%80%9[CD]|%E2%80%A8|\([SX]\(|WinSxS|default\.aspx|machineKey|ViewState'
Get-ChildItem -Path $LogDir -Filter "*.log" -Recurse -ErrorAction SilentlyContinue |
    Select-String -Pattern $nemesPattern |
    Select-Object Filename, LineNumber, Line -First 100 |
    Format-Table -AutoSize

# Also scan HTTP.sys HTTPERR logs (catches malformed NemesIIS requests dropped with 400 before reaching IIS)
Get-ChildItem -Path $HttpErrDir -Filter "*.log" -Recurse -ErrorAction SilentlyContinue |
    Select-String -Pattern $nemesPattern |
    Select-Object Filename, LineNumber, Line -First 50 |
    Format-Table -AutoSize

# 1B. Hunt fresh .aspx files in web root + generated .vb source / App_Web DLLs in Temporary ASP.NET Files
$cutoff = (Get-Date).AddHours(-$LookbackHr)
$huntPaths = @($WebRoot, "C:\Windows\Temp") + ($AspNetTemp | Where-Object { Test-Path $_ })
Get-ChildItem -Path $huntPaths -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object {
        $_.LastWriteTime -gt $cutoff -and
        $_.Extension -in @('.aspx', '.ashx', '.asmx', '.asax', '.cs', '.vb', '.dll', '.exe', '.ps1', '.bat', '.cmd')
    } |
    Select-Object FullName, Length, CreationTimeUtc, LastWriteTimeUtc |
    Sort-Object LastWriteTimeUtc -Descending |
    Format-Table -AutoSize

# 1C. Check Security Event Log for w3wp.exe spawning vbc.exe or recon tools (whoami, netstat, tasklist)
#     (Requires Process Creation 4688 auditing + "Include command line in process creation events" GPO)
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $cutoff } -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'w3wp\.exe' } |
    Select-Object TimeCreated, @{n='Detail';e={ ($_.Message -split "`n" | Select-String 'New Process Name|Creator Process Name|Process Command Line') -join ' | ' }} |
    Format-Table -Wrap

# Check active outbound TCP connections from w3wp.exe (NemesIIS does not need to call out; outbound = tool staging)
$w3wpPids = (Get-Process -Name w3wp -ErrorAction SilentlyContinue).Id
if ($w3wpPids) {
    Get-NetTCPConnection -OwningProcess $w3wpPids -State Established,SynSent -ErrorAction SilentlyContinue |
        Select-Object OwningProcess, LocalAddress, LocalPort, RemoteAddress, RemotePort, State |
        Format-Table -AutoSize
}

# 1D. Audit rogue IIS modules, scheduled tasks, & local Administrators for persistence
if (Get-Module -ListAvailable -Name WebAdministration) {
    Import-Module WebAdministration -ErrorAction SilentlyContinue
    Get-WebGlobalModule | Select-Object Name, Image | Format-Table -AutoSize
    Get-WebManagedModule | Select-Object Name, Type | Format-Table -AutoSize
}
Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft\*' } |
    Select-Object TaskName, TaskPath, State | Format-Table -AutoSize
Get-LocalGroupMember -Group "Administrators" | Select-Object Name, ObjectClass, PrincipalSource

# 1E. Check installed hotfixes (.NET Framework update for CVE-2026-142748 + OOB OS update for CVE-2026-105519)
Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 15 HotFixID, Description, InstalledOn | Format-Table -AutoSize

# ==============================================================================
# 2. CONTAINMENT & MACHINEKEY ROTATION (COMMENTED OUT - STATE-CHANGING)
# ==============================================================================

# 2A. Stop IIS during forensics/patching (run AFTER memory/process snapshot)
# iisreset /stop

# 2B. Optional local Windows Firewall isolation (allow management jump host separately)
# New-NetFirewallRule -DisplayName "IR-Isolate-Block-Public-Web" -Direction Inbound -Protocol TCP -LocalPort 80,443 -Action Block

# 2C. Generate cryptographically random ASP.NET machineKey (AES 256-bit + HMACSHA256 512-bit)
#     Run AFTER installing BOTH .NET + OOB IIS patches and performing a FULL SERVER REBOOT.
#     Also rotate even without confirmed recon if the server sat exposed and unpatched after Dec 8, 2026.
#     Deploy the EXACT SAME <machineKey ... /> element across ALL nodes in a web farm simultaneously.
function New-AspNetMachineKeyXml {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $decBytes = New-Object byte[] 32   # 256-bit AES decryptionKey (64 hex chars)
        $valBytes = New-Object byte[] 64   # 512-bit HMACSHA256 validationKey (128 hex chars)
        $rng.GetBytes($decBytes)
        $rng.GetBytes($valBytes)
        $decHex = ($decBytes | ForEach-Object { $_.ToString("X2") }) -join ""
        $valHex = ($valBytes | ForEach-Object { $_.ToString("X2") }) -join ""
        "<machineKey validationKey=`"$valHex`" decryptionKey=`"$decHex`" validation=`"HMACSHA256`" decryption=`"AES`" />"
    } finally {
        $rng.Dispose()
    }
}
# New-AspNetMachineKeyXml

# 2D. Restore IIS & remove temporary isolation rule ONLY after patching, full reboot, key/secret rotation, and perimeter scoping
# Remove-NetFirewallRule -DisplayName "IR-Isolate-Block-Public-Web"
# iisreset /start

# ==============================================================================
# 3. POST-RESTORE VERIFICATION (READ-ONLY)
# ==============================================================================

# Confirm IIS worker processes are running cleanly with no unexpected child shells
Get-Process -Name w3wp -ErrorAction SilentlyContinue | Select-Object Id, ProcessName, StartTime
