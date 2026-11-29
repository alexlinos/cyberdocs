# First 60 Minutes BEC Playbook — PB-01: Phished Creds & MFA Token Theft (AiTM)

Companion to [**10-Min War Game #01**](https://www.youtube.com/watch?v=FXnhcjtC8gU). One compromised user, Microsoft 365, Entra ID P1. Time markers follow the episode: `T+00m` is the helpdesk call.

**Use this when:** a user reports auto-replies or bounces for mail they never sent, or Message Trace shows a burst of outbound shares or invoices.

**Stop and escalate instead if:** the account holds an admin role, or you find new admins, new apps with tenant-wide permissions, or federation changes. That's a tenant compromise. Go to your full IR plan or call in DFIR.

**Files:** [`action-log-template.md`](action-log-template.md) (blank log plus the episode's example) · [`commands.ps1`](commands.ps1) (PowerShell runbook, in the same order as this list)

---

## 1. Confirm it (`T+02m`)

- [ ] **Open a ticket and note the call time.** Record who called, a callback number you already trust, and when. Portals show UTC, so pick local time or UTC for the log and note the offset.
- [ ] **Run a message trace on the user.** Exchange admin center → Mail flow → Message trace → Start a trace. Set Sender to the user and the time range to the last 24 hours. A burst of identical "shared a file with you" or invoice mail to outside domains confirms it. [Message trace](https://learn.microsoft.com/en-us/exchange/monitoring/trace-an-email-message/new-message-trace)
- [ ] **Note what's missing.** An empty Sent Items alongside a full trace means someone cleaned up. Note who got the mail, and who didn't: attackers often skip internal recipients so no coworker asks questions.
- [ ] **Export the trace.** It's your notification list later, because the sent copies may already be gone. [Get-MessageTraceV2](https://learn.microsoft.com/en-us/powershell/module/exchange/get-messagetracev2)

## 2. Start the action log (`T+05m`)

- [ ] **Open the log before you change anything.** Use Notepad, a pencil, or [`action-log-template.md`](action-log-template.md). The first two lines are when the user called and when Message Trace confirmed it.
- [ ] **Split the work if there are two of you.** One person documents while the other contains. When management or the insurer asks "when did we cut them off?", you'll have timestamps, not guesses.

## 3. Lock the door (`T+07m`)

Pick your lane, then do the three Entra steps whichever lane you're in.

- [ ] **All on-prem:** disable the user in AD, reset the password, and kill OWA, ActiveSync and VPN sessions. Timestamp each one.
- [ ] **Hybrid:** disable the user in Active Directory, then block sign-in in the Microsoft 365 admin center right away (Users → Active users → user → Block sign-in) rather than waiting on sync. Don't skip the AD side: the next sync flips a cloud-only block back on. Push a delta sync when you can. [Block sign-in](https://learn.microsoft.com/en-us/microsoft-365/admin/add-users/remove-former-employee-step-1) · [Sync scheduler](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-sync-feature-scheduler)
- [ ] **M365 only:** block sign-in in the Microsoft 365 admin center. Log the time.
- [ ] **Revoke sessions.** Entra admin center → Users → user → Overview → **Revoke sessions**. This revokes the user's refresh tokens and forces a fresh sign-in everywhere. Blocking sign-in alone doesn't stop the session the attacker already has. [Revoke user access](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access)
- [ ] **Require MFA re-registration.** Users → user → Authentication methods → **Require re-register multifactor authentication**. Record any phone, Authenticator app or key the user doesn't recognize, then delete it. [Authentication methods](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-userdevicesettings)
- [ ] **Expect a lag.** Access tokens that were already issued live 60–90 minutes unless the app supports Continuous Access Evaluation, so don't stop here. Your proof the lock held is a failed attacker sign-in with error `50057` (account disabled). [Access token lifetime](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens) · [CAE](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation) · [Error codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes)

## 4. Read the logs and build a perimeter (`T+15m`)

- [ ] **Take a breath.** The user stays locked out. If you have an MSSP or security partner, bring them in now. Don't rush to give the user access back.
- [ ] **Read the sign-in logs.** Entra → Users → user → Sign-in logs, checking both **Interactive** and **Non-interactive**. Walk back to the first bad attempt. The AiTM pattern looks like this:
  - failed sign-ins from an unfamiliar IP ("bad password", then "MFA required")
  - an MFA approval from the user's own phone in the same minute
  - a success
  - minutes later, a sign-in from a different device or location riding the stolen session

  [Sign-in logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins)
- [ ] **Collect every attacker IP.** Write each one into the log.
- [ ] **Block them tenant-wide.**
  - Create a named location: Conditional Access → Named locations → **IP ranges location**, for example `Attacker IPs - INC-01`.
  - Create a policy that targets **All users**, excludes your break-glass accounts, and covers all resources.
  - Under Network, set **Selected locations** to that named location.
  - Set Grant to **Block access**.

  This works on P1. [Named locations](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network) · [Block by location](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-by-location) · [Break-glass accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access)
- [ ] **Kill the lure.** If the attacker shared a file from the user's OneDrive, save a copy for evidence, stop all sharing on it, then remove the file. [Stop sharing](https://support.microsoft.com/en-us/office/stop-sharing-onedrive-or-sharepoint-files-or-folders-or-change-permissions-0a36470f-d7fe-40a0-bd74-0ac6c1e13323)
- [ ] **Glance at Risky users.** The user will probably be there. On P1 it's reporting only: nothing blocks automatically without P2 risk-based Conditional Access. [Investigate risk](https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-investigate-risk)

## 5. Let Hawk tell the story (`T+30m`)

- [ ] **Run `Start-HawkUserInvestigation` on the user.** Hawk is a free, open-source PowerShell module. It pulls mailbox config, inbox rules, forwarding, audit data and message trace into a timestamped folder. Read the `_Investigate` files first. [Hawk on GitHub](https://github.com/T0pCyber/hawk) · [hawkforensics.io](https://hawkforensics.io)
- [ ] **Look for hidden inbox rules.** They usually have one-character names (`.`, `/`), mark mail as read, and move it to a folder nobody opens, such as Conversation History or RSS Subscriptions. Note which words each rule hides: that tells you what the attacker didn't want the user to see.
- [ ] **Check what they read.** `MailItemsAccessed` events from attacker IPs make this a data-exposure question. Loop in leadership, legal and your insurance carrier. [MailItemsAccessed](https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts)
- [ ] **Run `Start-HawkTenantInvestigation`.** It won't hand you green checkmarks; it hands you homework. Work through every `[INVESTIGATE]` item (mailbox permission changes, consent grants, RBAC changes) before you call this contained to one account.

## 6. Clean up and bring the user back (`T+45m`)

- [ ] **Remove the rules.** `Get-InboxRule -IncludeHidden`, then `Remove-InboxRule` on each malicious rule. Check forwarding and delegates (Full Access, Send As, Send on Behalf). [Get-InboxRule](https://learn.microsoft.com/en-us/powershell/module/exchange/get-inboxrule) · [Remove-InboxRule](https://learn.microsoft.com/en-us/powershell/module/exchange/remove-inboxrule) · [Compromised mailbox](https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account)
- [ ] **Check OAuth consents.** Entra → Enterprise applications → look at the user's consented apps and revoke anything unfamiliar. [Review app permissions](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/manage-application-permissions)
- [ ] **Call the user out of band.** By phone or in person, never by email. Confirm what they clicked, and on which device.
- [ ] **Reset the password and notify.** Use your message trace export as the notification list. If Defender restricted the user for sending spam, release them from **Restricted entities**. [Restricted entities](https://learn.microsoft.com/en-us/defender-office-365/outbound-spam-restore-restricted-users)
- [ ] **Re-enable.** Unblock sign-in (and enable the account in AD for hybrid); the user re-registers MFA. Log the time.
- [ ] **Find the infection vector.** Check the user's inbound mail just before the first bad sign-in, and who else in your tenant got the same message. If it came from a partner's real account, get your own house in order first, then tell their security team out of band.

## 7. Hot wash (`T+55m`)

- [ ] **Pull out the action log and ask what you can do better.** Four levers you can pull today on P1:
- [ ] **Phishing-resistant MFA.** Use FIDO2 keys or passkeys enforced with an authentication strength. An AiTM proxy can't replay them. [Authentication strengths](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths)
- [ ] **Require a compliant device.** With Conditional Access in place, a stolen session is useless on the attacker's machine. It would also block personal phones, so decide where your BYOD line is. [Require compliant device](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-compliance)
- [ ] **Turn off user OAuth consent.** [User consent settings](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-user-consent)
- [ ] **Set an outbound limit.** In the anti-spam outbound policy, set an external recipient limit with the action **Restrict the user from sending mail**. 200 emails in 8 minutes should trip an alarm. [Outbound spam policies](https://learn.microsoft.com/en-us/defender-office-365/outbound-spam-policies-configure)
- [ ] **Know the next rung.** Entra P2 adds risk-based Conditional Access. ITDR (identity threat detection and response) watches sessions in real time and can kill one before the first hidden rule goes in.

---

**Guardrails**
- This is tactical triage, not legal advice. If personal data may have been exposed, check your breach-notification obligations (regulator, contracts, insurer) and record that decision in the log.
- Hawk reads Microsoft 365 and Entra data. It doesn't look at endpoints, so pair it with your EDR.
- Attacker IP blocks are temporary because attackers rotate infrastructure. Phishing-resistant MFA and device compliance are the real fix.
- Test the commands in [`commands.ps1`](commands.ps1) in a non-production tenant first.
