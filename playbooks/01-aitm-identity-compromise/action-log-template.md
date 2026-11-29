# Action Log — PB-01

Start it before you click a single disable button. Notepad or a pencil is fine. Write one line per thing you did or found, and put the time first.

```text
DATE:                     TICKET:
USER:                     HANDLER:
TIMES IN: local / UTC     SCRIBE:

__:__ — User called:
__:__ — Message trace confirmed:
__:__ —
__:__ —
__:__ —

ATTACKER IPs:
```

## Example (War Game #01)

```text
11:38 — User reported vanishing auto-replies
11:40 — Message Trace: 200+ shares to 120+ orgs; Sent Items empty
11:45 — Disabled account in AD + Blocked sign-in in M365
11:46 — Entra: Revoked sessions + Required re-register MFA
11:58 — California re-entry failed AADSTS50057 — lock held
12:00 — Named Location + CA IP block; pulled OneDrive lure PDF
12:10 — Hawk User & Tenant sweep: rules "." + "/", ~900 accessed
12:24 — Evicted rules, verified MFA/OAuth, notified 120+ recipients
12:32 — Traced infection vector (Fabrikam); reported out-of-band
```
