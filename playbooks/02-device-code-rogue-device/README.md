# PB-02: Rogue Entra ID Devices & Device Code Phishing (First 60 Minutes)

Companion to [**10-Min War Game #02**](https://www.youtube.com/watch?v=1dBUgD7tTos) and follow-up to [*5-Min Win #04: Block Entra Device Code Flow*](https://youtube.com/shorts/dx7LjWfo77I). Grounded in the December 4, 2026 Huntress campaign (468 rogue Entra-joined Windows devices across 326 identities in 305 organizations).

**Use this when:** a user remains active in Exchange/SharePoint after a password reset, a strange Windows device appears in Entra ID (`^MH-[0-9A-F]{16}$` or EOL OS build `10.0.19041.928`), or sign-in logs show unexpected `Device Code` flows.

**Stop and escalate instead if:** the compromised identity holds a privileged admin role, or you see new app consents with tenant-wide permissions, new admins, or federation changes. That is a tenant compromise. Go to your full IR plan or call in DFIR.

**Files:** [`action-log-template.md`](action-log-template.md) (Notepad template + War Game #02 example) · [`commands.ps1`](commands.ps1) (Microsoft Graph & Exchange PowerShell runbook)

---

## 1. Spot & Scope (`T+02m`)

- [ ] **Do not rely on alerts alone.** In Huntress's cohort of 36 organizations running Defender XDR (47 victims), Defender raised an incident on only **25 of 47**.
- [ ] **Understand why a password reset failed.** Device code phishing (`microsoft.com/devicelogin`) steals **Microsoft Authentication Broker** tokens (`T1528`), allowing ROADtools (`T1588.002`) to join a rogue Entra Windows device (`T1098.005`) and mint a **Primary Refresh Token (PRT)** (`T1550.001`). A PRT survives password resets and can satisfy registered-device Conditional Access.

## 2. Start the Action Log (`T+05m`)

- [ ] **Open [`action-log-template.md`](action-log-template.md) before changing anything.** Record the escalation time, affected UPN, and any rogue `DeviceId` / `DisplayName` values you find.

## 3. Hunt the 4 High-Signal IOCs (`T+10m`)

Check both the affected user and the wider tenant (`Entra admin center -> Identity -> Devices -> All devices` and `Sign-in logs`):

| Signal | What to Look For | Source / Context |
| :--- | :--- | :--- |
| **Device Name Regex** | `^MH-[0-9A-F]{16}$` (e.g. `MH-51FB898341CEA47A` seen across 24 orgs in 10 days; 46 names reused across tenants); also watch `DESKTOP-` + 8-char clusters | Huntress (Dec 4, 2026) |
| **OS Build & Hardware** | `10.0.19041.928` (hardcoded ROADtools Win10 2004, EOL 2021); also `10.0.19045.2006`, `10.0.19045.0`, `10.0.26100` with **no hardware IDs**, no Intune MDM, no BitLocker key | Huntress (Dec 4, 2026) |
| **Auth Protocol & UAs** | Interactive: `Authentication Protocol = Device Code`. Non-interactive User-Agents: `python-requests`, `python-httpx`, `node`, `node-fetch`, `undici`, `axios`, `Dsreg/10.0 (Windows ...)`, headless Chrome, old Edge/WebView | Huntress (Dec 4, 2026) |
| **5 Datacenter IPs** | `181.214.147.42`, `92.62.251.249`, `37.252.11.196`, `146.103.38.149`, `193.109.193.166` (plus US/UK residential proxy sign-ins capped at ~2 victims per exit IP) | Huntress (Dec 4, 2026) |

## 4. Evict in Exact Order (`T+20m`)

Do **not** skip ahead to a password reset. Run these four steps in order:

1. - [ ] **Delete the rogue device in Entra ID.** `Entra admin center -> Identity -> Devices -> All devices` -> select the rogue device -> **Delete** (or `Remove-MgDevice` in [`commands.ps1`](commands.ps1)). This invalidates the device object and its PRT at the directory level.
2. - [ ] **Revoke user sessions.** `Users -> user -> Overview -> Revoke sessions` (`Revoke-MgUserSignInSession`). Kills Broker refresh tokens and forces fresh authentication. *(Note: without CAE, existing 60-90m JWT access tokens can linger until expiry.)*
3. - [ ] **Reset credentials.** Disable/reset in AD first if hybrid (then trigger delta sync or block sign-in in M365), or reset directly in Entra/M365 if cloud-only. Call the user out of band before restoring access.
4. - [ ] **Audit persistence.** `Authentication methods` -> **Require re-register MFA** and remove any unknown Authenticator apps, phone numbers, or FIDO2 keys. Check Exchange for hidden inbox rules (`Get-InboxRule -Mailbox $TargetUPN -IncludeHidden`), forwarding, and Entra Enterprise Apps for rogue OAuth consents.

## 5. Tenant-Wide Sweep (`T+30m`)

- [ ] **Run the full Graph sweep in [`commands.ps1`](commands.ps1)** across all Entra devices (`^MH-[0-9A-F]{16}$`, EOL builds, empty `PhysicalIds`) and all `deviceCode` sign-in logs across the tenant before closing the incident.

## 6. Lock Down Entra Device Settings (`T+45m`)

Go to `Entra admin center -> Identity -> Devices -> Device settings` ([MS Learn](https://learn.microsoft.com/en-us/entra/identity/devices/manage-device-identities)):

- [ ] **Users may join devices to Microsoft Entra:** change from `All` to `Selected` (IT/provisioning admins only).
- [ ] **Users may register their devices with Microsoft Entra:** restrict to `None` or `Selected` where possible.
- [ ] **Maximum number of devices per user:** lower from the default **`50`** to `5` or `10`.
- [ ] **Microsoft Learn MFA Gotcha:** If you enforce MFA using the Conditional Access user action **`Register or join devices`** (recommended for **Entra ID P1+**), you **MUST** set the legacy **Require Multifactor Authentication to register or join devices** toggle on the Device settings page to **`No`** to avoid policy conflicts.

## 7. Hot Wash by Licensing Tier (`T+55m`)

- [ ] **Below Entra ID P1:** Enable **Security Defaults** + lock down **Entra Device Settings** (including the legacy Device Settings MFA toggle set to `Yes`).
- [ ] **Entra ID P1+:** Deploy Conditional Access **Block device code flow** ([5-Min Win #04](https://youtube.com/shorts/dx7LjWfo77I)), excluding break-glass accounts and Teams Android devices (Rooms, phones, panels). Add CA user action **Register or join devices** (set Device Settings MFA to `No`) and **Require device to be marked as compliant** for sensitive apps so unmanaged ROADtools devices are blocked.
- [ ] **Entra ID P2 / ITDR:** Enable user-risk and sign-in-risk Conditional Access policies and evaluate real-time Identity Threat Detection & Response.

---

## Guardrails

- This is tactical triage, not formal legal, cyber insurance, or DFIR advice.
- Blocking Device Code Flow does **not** stop Adversary-in-the-Middle (AiTM) reverse-proxy phishing (see [PB-01](../01-aitm-identity-compromise/README.md) for AiTM and passkeys/FIDO2).
- Test all commands in [`commands.ps1`](commands.ps1) in a non-production tenant first.
