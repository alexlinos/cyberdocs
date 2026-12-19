# Post-Incident Hot-Wash Template

Fix the process, not the person. Book 45 to 60 minutes while it's still fresh, and **send this doc out the day before** so people fill in their notes ahead of time.

---

```text
INCIDENT / TICKET:
DATE:                     SEVERITY:
INCIDENT LEAD:            PLAYBOOK USED:
PARTICIPANTS:
```

### Summary
*Write 2 to 3 plain sentences: what happened, what the impact was, and how it was stopped.*

### What went well
* 

### What went OK
* *(Worked, but could have been smoother)*

### What didn't go well
* *(Rule of thumb: every item here should turn into an owned fix below)*

### Open Questions

| Priority | Question | Status / Answer |
| :--- | :--- | :--- |
| P0 | Was sensitive data accessed or exfiltrated? | |
| P0 | Are any other accounts, devices, or hosts impacted? | |

### Follow-Up Action Items

| Priority | Fix | Owner | Target Date | Ticket |
| :--- | :--- | :--- | :--- | :--- |
| P1 | | | | |
| P2 | | | | |

---

## Example (War Game #01)

```text
INCIDENT / TICKET: INC-2026-014
DATE: 2026-03-12          SEVERITY: Sev 2 (High)
INCIDENT LEAD: Alex       PLAYBOOK USED: PB-01 (AiTM BEC)
PARTICIPANTS: Alex (Incident Lead), Jordan (Helpdesk), Sam (Messaging Admin)
```

### Summary
A user clicked a vendor invoice lure and approved an AiTM proxy MFA prompt, giving the attacker an active M365 session. The attacker sent 200+ OneDrive share lures to 120+ external organizations and created hidden inbox rules to hide replies. The account was disabled in AD and M365, sessions were revoked, attacker IPs were blocked via Conditional Access, and all external recipients were notified.

### What went well
* Helpdesk escalated immediately instead of just resetting the password and closing the ticket.
* Timestamped action log captured exact containment times for management and cyber insurance.
* `Start-HawkUserInvestigation` quickly surfaced the hidden `.` and `/` inbox rules.

### What went OK
* Message Trace gave us the full recipient list after Sent Items was purged, though exporting and deduplicating 120+ external domains took 15 minutes manually.

### What didn't go well
* Disabling in AD didn't cut off M365 fast enough; we had to block sign-in in the cloud too.
* Standard push MFA didn't stop an AiTM reverse-proxy login.

### Open Questions

| Priority | Question | Status / Answer |
| :--- | :--- | :--- |
| P0 | Was sensitive data accessed or exfiltrated? | ~900 items accessed in mailbox search/sync; no OneDrive bulk download outside the lure file. Reported to Legal. |
| P0 | Are any other accounts, devices, or hosts impacted? | Confirmed single user; tenant-wide Hawk and sign-in sweep found no other compromised accounts. |

### Follow-Up Action Items

| Priority | Fix | Owner | Target Date | Ticket |
| :--- | :--- | :--- | :--- | :--- |
| P1 | Roll out phishing-resistant MFA (FIDO2 / passkeys) for finance and leadership | Alex | 2026-04-01 | SEC-104 |
| P2 | Add a pre-built "Attacker IPs" Conditional Access block template in Entra | Sam | 2026-03-20 | SEC-105 |
