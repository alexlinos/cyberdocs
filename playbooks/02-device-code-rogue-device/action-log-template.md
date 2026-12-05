# Action Log (PB-02)

Start it before you delete devices or reset passwords. Write one line per action or finding, and put the time first.

```text
DATE:                     TICKET:
USER:                     HANDLER:
TIMES IN: local / UTC     SCRIBE:

__:__ - Escalation / report:
__:__ - Rogue device(s) found (Name / ObjectId):
__:__ - Device deleted in Entra ID:
__:__ - Sessions revoked + credentials reset:
__:__ - MFA methods + inbox rules audited:

ROGUE DEVICE IDs:
ATTACKER IPs:
```

## Example (War Game #02)

```text
09:42 - Tier 1 escalation: Morgan Ellis still active after yesterday's password reset
09:47 - Sign-in logs: Device Code auth + python-requests/2.32.5 non-interactive hits
09:52 - Found rogue Entra-joined Windows device MH-51FB898341CEA47A (OS 10.0.19041.928, no HWID)
10:02 - Deleted rogue device object in Entra ID (PRT invalidated)
10:04 - Revoked user sessions + reset password + required MFA re-registration
10:12 - Tenant-wide Graph sweep: 0 additional MH- devices or deviceCode compromises
10:27 - Locked Entra Device Settings (Selected join, cap 10, CA Register/Join MFA on, legacy toggle No)
10:40 - Deployed Block Device Code Flow CA policy (excluded break-glass + Teams Android)
```
