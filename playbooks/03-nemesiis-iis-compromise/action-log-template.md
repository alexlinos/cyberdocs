# Action Log (PB-03)

Start it before rebooting the server or deleting web shells. Write one line per action or finding, and put the time first.

```text
DATE:                     TICKET:
SERVER / SITE:            HANDLER:
TIMES IN: local / UTC     SCRIBE:

__:__ - Alert / detection (EDR / IIS log):
__:__ - Server isolated (EDR / FW) + snapshot taken:
__:__ - IIS logs & volatile state preserved:
__:__ - Suspicious HTTP 200s / shells / machineKey hits:
__:__ - Both patches (.NET + OOB OS) installed & rebooted:
__:__ - machineKey + web.config secrets + passwords rotated:
__:__ - 4-layer perimeter scoping verified before restore:

ATTACKER IPs:
DROPPED FILES / PROCESSES:
```

## Example (War Game #03)

```text
T+00m - EDR alert: w3wp.exe -> vbc.exe + outbound HTTPS connection (NemesIIS hunt)
T+03m - Host isolated in EDR + public 80/443 blocked at edge firewall; VM disk snapshot started
T+08m - Copied W3SVC + HTTPERR + Security/PowerShell logs off host; checked w3wp outbound; iisreset /stop
T+15m - Log review: WinSxS default.aspx & (S(...)) hits (200s & 500s) + 46s burst requesting machineKey
T+32m - Checked wwwroot (.aspx), Temporary ASP.NET Files (.vb), & IIS modules (clean); no AD/SQL pivot
T+40m - Installed Dec .NET update + OOB Windows IIS update (CVE-2026-105519), rebooted & verified
T+46m - Rotated explicit AES-256/HMACSHA256 machineKey, web.config SQL creds, & service passwords
T+54m - Applied US-only Geo-IP + Hosting ASN + VPN + Tor blocks + WAF rate limits; restored service
```
