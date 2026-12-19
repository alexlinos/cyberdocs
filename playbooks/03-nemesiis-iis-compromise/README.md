# PB-03: NemesIIS Web Server Compromise & Containment (First 60 Minutes)

Companion to [**10-Min War Game #03**](https://www.youtube.com/watch?v=NniwYOcDknA). Covers rapid triage, offline forensics, eviction, two-patch remediation, ASP.NET `machineKey` rotation, and 4-layer perimeter scoping for **NemesIIS** (`CVE-2026-142748`, CVSS 9.8) and its linked IIS path-equivalence flaw (`CVE-2026-105519`).

**Use this when:** EDR alerts on `w3wp.exe` spawning `vbc.exe` followed by recon (`whoami`, `netstat`, `tasklist`), IIS/`HTTPERR` logs show `WinSxS` `default.aspx` / `(S(...))` / `(X(...))` probes, or an unpatched `.NET Framework` / IIS web server sat internet-facing after December 8, 2026.

**Stop and escalate instead if:** you observe lateral movement from the web server to domain controllers, SQL/database exfiltration, ransomware staging, or credential harvesting beyond the local app pool. Trigger your full IR plan or engage DFIR.

**Files:** [`action-log-template.md`](action-log-template.md) (Notepad template + War Game #03 example) · [`commands.ps1`](commands.ps1) (IIS forensics, `.vb`/web-shell/module hunt, `machineKey` rotation, & patch verification runbook)

### Free Read-Only Hunt Scripts (Review Before Running)

Any IIS server that was internet-facing before patching should be checked. `IIS2Bleed` (`CVE-2026-145705`) is patched alongside NemesIIS.

- **NemesIIS Hunt (`CVE-2026-142748`):** <https://github.com/valystrum/Valystrum-NemesIIS-Hunt>
- **IIS2Bleed Hunt (`CVE-2026-145705`):** <https://github.com/valystrum/Valystrum-IIS2Bleed-Hunt>
- **IIS Path Equivalence Hunt (`CVE-2026-105519`):** <https://github.com/valystrum/Valystrum-CVE-2026-105519-Hunt>
- **Free Threat Feeds:** <https://threatfeedme.app>

---

## 1. Pull the Plug & Preserve Forensics (`T+05m`)

Do **not** reboot first. A reboot wipes volatile memory and active shell state before you know what the attacker touched.

- [ ] **Isolate at the network layer.** Trigger EDR host containment or drop public `80/443` ingress at the edge firewall.
- [ ] **Open [`action-log-template.md`](action-log-template.md) before modifying the box.**
- [ ] **Capture forensic artifacts.** Snapshot the VM disk and volatile memory (if available), then copy `C:\inetpub\logs\LogFiles\W3SVC*`, kernel-level `C:\Windows\System32\LogFiles\HTTPERR\` (`HTTP.sys` drops malformed NemesIIS probes with `400` before they hit IIS logs), Windows Security/PowerShell logs, and EDR `w3wp.exe` process trees to a clean analyst workstation.
- [ ] **Check outbound connections from `w3wp.exe`.** NemesIIS does not need to call out (output returns in the HTTP response). If `w3wp.exe` called out, trace where it went and whether tools were pulled down.
- [ ] **Stop IIS during triage.** Run `iisreset /stop` after memory/process capture so no additional requests hit `w3wp.exe`.

## 2. Read the IIS Logs & EDR Timeline (`T+15m`)

- [ ] **Trace `w3wp.exe -> vbc.exe` -> `w3wp.exe` children.** `vbc.exe` is just the compiler. The payload runs inside `w3wp.exe`, so recon child processes (`whoami`, `netstat`, `tasklist`) appear under `w3wp.exe` a second or so later.
- [ ] **No child processes does NOT clear the server.** `machineKey` theft and file reads stay in-process inside `w3wp.exe`; always check for anything touching `machineKey`.
- [ ] **Do NOT trust HTTP status codes.** Pull IIS logs right before the `vbc.exe` spawn and hunt for long paths into `WinSxS` `default.aspx` and cookieless `(S(...))` / `(X(...))` tokens across **all** status codes: a `500` can still mean the payload executed, and standard IIS logs do not record response bodies.

## 3. Decide: Rebuild vs. Clean In-Place (`T+24m`)

- [ ] **If recon ran, treat the box as compromised.** Preferred path: rebuild from a known-good gold image, deploy freshly patched binaries/app code, and issue a brand-new `machineKey` and secrets.
- [ ] **If cleaning in-place:** Evict, apply both patches + full reboot, and rotate `machineKey` + all secrets before restoring public access.
- [ ] **Dec 8 exposure rule:** Even without confirmed recon, if the server sat exposed and unpatched after **December 8, 2026**, rotate the `machineKey` anyway.

## 4. Evict, Hunt & Rotate in Exact Order (`T+30m`)

Run Section 1 & Section 2 of [`commands.ps1`](commands.ps1):

1. - [ ] **Hunt web shells, `.vb` source, & rogue IIS modules.** Check `C:\inetpub\wwwroot` for new `.aspx` files with fresh timestamps, inspect `C:\Windows\Microsoft.NET\Framework*\v4.0.30319\Temporary ASP.NET Files` (generated `.vb` source files can hold the injected code verbatim), audit `w3wp.exe` child processes, rogue IIS global/managed modules (`Get-WebGlobalModule` / `Get-WebManagedModule`), scheduled tasks, services, and local administrators.
2. - [ ] **Apply BOTH Microsoft patches + Full Server Reboot (`Two-Patch Trap`).**
   - Install the December 2026 **.NET Framework security update** for `CVE-2026-142748` (ships separately from Windows OS cumulative updates, e.g. `KB5137295` on Server 2016).
   - Install the **out-of-band Windows OS update** for `CVE-2026-105519` (e.g. `KB5143581` on Server 2016).
   - **Perform a full server reboot** (restarting only IIS or app pools can leave vulnerable code in memory) and verify both updates with `Get-HotFix`.
3. - [ ] **Rotate ASP.NET `machineKey` AFTER patching.** Generate explicit 256-bit `AES` (`decryptionKey`) and 512-bit `HMACSHA256` (`validationKey`) values and deploy the **exact same** key pair across all web farm nodes simultaneously. Do not just delete `<machineKey>` to rely on `AutoGenerate` (that does not safely clear compromised registry-backed keys), and expect active sessions to re-authenticate.
4. - [ ] **Rotate all secrets & passwords.** Replace SQL connection strings, API keys in `web.config`, app-pool service accounts, and local/domain admin credentials that touched the server.

## 5. Why Threat Feeds & Geo-IP Alone Misses It (`T+45m`)

Real-world 7-day IIS attack telemetry (`1.26M` requests, `197` attack IPs, `17` IPs with `79` HTTP `200`s) shows why single-layer blocks fail:

| Defense Tested | Attack IPs Caught (of `197`) | HTTP `200` IPs Caught (of `17`) | Critical Blind Spot |
| :--- | :--- | :--- | :--- |
| **Threat Feed (Medium ~46.7K)** | `9` (`4.6%`) | `3` | Missed the US hosting IP that stole `machineKey` in 46s |
| **Threat Feed (All ~305K)** | `23` (`11.7%`) | `9` | Missed the US hosting IP that stole `machineKey` in 46s |
| **US-Only Geo-IP** | `38` non-US (`19.3%`) | `10` non-US | `159` attack IPs (`7` with `200`s) were US-registered |

## 6. Tighten Perimeter Scoping Before Going Live (`T+52m`)

For a US-based website, apply a **4-layer perimeter** before re-enabling `80/443`:

- [ ] **Layer 1 - Geo-IP Allowlist:** Allow US-only traffic if your business and APIs only serve US users.
- [ ] **Layer 2 - Block Hosting / Datacenter / Cloud ASNs:** Block traffic from cloud/VPS providers (AWS, Azure, GCP, DigitalOcean, OVH, etc.) on human-facing web endpoints to stop unflagged VPS attackers. Allowlist your vulnerability scanners first, and carve out explicit allowlists for known partner webhooks or uptime monitors.
- [ ] **Layer 3 - Block VPN Providers & Tor Exit Nodes:** Drop commercial VPN ASNs and Tor exit lists unless a documented business exception requires them. If your users come from a few carriers or ISPs, allow only those.
- [ ] **Layer 4 - WAF + Threat Feeds + Rate Limits + EDR:** Keep threat feeds enabled (for example, <https://threatfeedme.app>), make sure your IPS or WAF sees decrypted traffic (public cert loaded), enforce burst rate limiting to blunt residential proxy sprays, run IIS under a least-privilege app pool, and alert immediately if `w3wp.exe` spawns `vbc.exe` or any recon shell.
- [ ] **Be Ready Offline:** Know in advance who has authority to take the server offline, and maintain out-of-band communication outside corporate email. Do not count on external IR firms responding fast or at all.

---

## Guardrails

- Never rely on patching alone without rotating ASP.NET `machineKey` values on any server exposed and unpatched after December 8, 2026.
- Confirm customer and regulatory notification requirements with legal/leadership before closing the incident.
- This is tactical triage, not formal legal, cyber insurance, or DFIR advice.
