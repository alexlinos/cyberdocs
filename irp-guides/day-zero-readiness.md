# Day-Zero IR Readiness Checklist

A one-page setup list to complete before an incident happens. Every item here is something IT and security teams end up wishing they had sorted out before a real breach.

---

## 1. People & Ownership

- [ ] **Name an Incident Lead and a backup.** Decide who runs the response during normal hours, who covers when they're out, and what realistic after-hours coverage looks like for your team size.
- [ ] **Fill out and print the emergency contacts sheet.** Complete [`emergency-contacts.md`](../templates/emergency-contacts.md) and keep an offline or printed copy. You shouldn't be digging through Outlook for phone numbers while Outlook is compromised.
- [ ] **Identify system owners ahead of time.** Know who owns identity (AD/Entra), email, backups, firewalls, and core apps (ERP, payroll, file servers) so you know who to pull onto a call without guessing.

## 2. Out-of-Band Comms & Evidence

- [ ] **Set up an out-of-band communication channel.** Create a backup group chat (such as Signal) or a printed phone tree for your core responders. Assume Microsoft Teams and corporate email are untrusted during an active identity or M365 compromise.
- [ ] **Pick a restricted place for tickets and evidence.** Make sure security incident tickets (IR-only helpdesk queue, no auto-emails) and working folders are locked down to responders only, since they often contain attacker IOCs, employee PII, or active vulnerabilities.

## 3. Legal, Insurance & Law Enforcement

- [ ] **Save your cyber insurance breach-coach hotline.** Read your policy's notification rules before an incident hits. Calling an unapproved DFIR firm on your own can void coverage.
- [ ] **Confirm legal counsel and reporting deadlines.** Know which outside or internal counsel handles breach response, and note any contractual, state, or regulatory notification clocks that apply to your organization.
- [ ] **Save a law enforcement contact before you need one.** Save the non-emergency cyber contact for your local FBI field office or CISA region (loop Legal in on when to call) so you're not cold-calling during a crisis.

## 4. Accounts, Logs & Backups

- [ ] **Maintain two tested break-glass accounts.** Keep two cloud-only Global Admin accounts excluded from Conditional Access, with long random passwords stored offline or in a physical safe, and test them on a schedule.
- [ ] **Verify audit logging is actually on.** Confirm Microsoft 365 Unified Audit Log, Entra ID sign-in logs, and Windows/firewall logging are enabled and retained long enough to investigate an incident.
- [ ] **Test one backup restore.** Offline or immutable backups only count if you've verified they restore cleanly under time pressure.

## 5. Run One Practice Drill

- [ ] **Run a 30-minute tabletop exercise.** Walk through [PB-01](../playbooks/01-aitm-identity-compromise/README.md) or [PB-02](../playbooks/02-device-code-rogue-device/README.md) with your team using a fake user. You'll immediately find missing admin permissions, stale phone numbers, and gaps in your log retention.
