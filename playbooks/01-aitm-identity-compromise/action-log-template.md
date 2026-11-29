# Action Log — PB-01

Open this at **step 2 (`T+05m`)**, before you click any disable button. Copy it into your ticket, a note, or a text file. Add one line per action or finding, and keep going until you close.

---

## Header

| Field | Value |
| :--- | :--- |
| Incident ID | |
| User (UPN) | |
| Environment | On-prem / Hybrid / M365 only |
| Reported by / callback number | |
| Handler | |
| Scribe | |
| Times are in | Local (UTC offset: ___ ) / UTC |

## Log

| Time | Step | Action or finding | Who | Evidence |
| :--- | :--- | :--- | :--- | :--- |
| | 1 Confirm | User called: | | Ticket |
| | 1 Confirm | Message trace: ___ messages to ___ external orgs, from ___ to ___ | | Trace export |
| | 3 Lock | Disabled in AD / blocked sign-in in M365 | | |
| | 3 Lock | Entra: Revoke sessions + Require re-register MFA. Removed methods: | | |
| | 3 Lock | Failed attacker sign-in `50057` (the lock held) | | Sign-in log |
| | 4 Perimeter | Attacker IPs: | | Sign-in log |
| | 4 Perimeter | Named location + CA block policy; lure file pulled | | Policy name |
| | 5 Hawk | User investigation: rules ___, forwarding ___, items accessed ___ | | Hawk folder |
| | 5 Hawk | Tenant investigation: `[INVESTIGATE]` items reviewed | | Hawk folder |
| | 6 Cleanup | Rules removed; forwarding, delegates and OAuth checked | | |
| | 6 Cleanup | Out-of-band call, password reset, recipients notified, re-enabled | | |
| | 6 Cleanup | Infection vector: | | |
| | | | | |

## Attacker IPs

| IP | Where / ASN | First seen | Last seen | In the CA block? |
| :--- | :--- | :--- | :--- | :--- |
| | | | | ☐ |
| | | | | ☐ |
| | | | | ☐ |

## Before you close

- [ ] Malicious inbox rules, forwarding and delegates removed
- [ ] Unknown MFA methods removed; re-registration required
- [ ] Unknown OAuth consents revoked
- [ ] Hawk tenant `[INVESTIGATE]` items reviewed; no spread beyond this user
- [ ] Recipients notified from the message trace export
- [ ] Partner whose account sent the lure told out of band (if applicable)
- [ ] Leadership, legal and insurer looped in (if mail was read or data was exposed)
- [ ] Breach-notification decision recorded (who, why, when)
- [ ] Hot wash held; hardening actions have an owner and due date

---

## Example: War Game #01

The log as it appears at the end of the episode. Every name is a placeholder.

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
