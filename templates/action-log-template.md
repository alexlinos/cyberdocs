# Action Log Template

Start this before you click a single disable button. Notepad or a pencil is fine. Write one line per thing you did or found, put the time first, and note whether your timestamps are local time or UTC.

```text
DATE:                     TICKET:
SEVERITY:                 AFFECTED USER / HOST:
HANDLER:                  SCRIBE:
TIMES IN: local / UTC

__:__ - Initial report / alert:
__:__ - Confirmation / scope check:
__:__ - Containment started:
__:__ -
__:__ -

IOCs (IPs / ACCOUNTS / FILES):

OPEN QUESTIONS:
- [P0] Was sensitive data accessed or exfiltrated?
- [P0] Are any other accounts, devices, or hosts impacted?
- [P1]
```

## Scenario-Specific Examples

Each playbook also includes a tailored action log with a filled-in worked example from the **10-Min War Games** series:

* [PB-01 Action Log (BEC / AiTM)](../playbooks/01-aitm-identity-compromise/action-log-template.md)
* [PB-02 Action Log (Rogue Entra Device)](../playbooks/02-device-code-rogue-device/action-log-template.md)
* [PB-03 Action Log (NemesIIS Web Server)](../playbooks/03-nemesiis-iis-compromise/action-log-template.md)
