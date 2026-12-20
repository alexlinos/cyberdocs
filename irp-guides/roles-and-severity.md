# Incident Roles & Severity Levels

A one-page reference for IT and security teams. Keep roles simple so everyone knows their job in the first five minutes.

---

## 1. The Three Roles

If you have three people, split these up. If you're a team of one or two, you still wear all three hats: just make sure the Scribe work doesn't get skipped.

* **Incident Lead:** Owns the call, tracks the big picture, approves major containment steps, updates leadership, and calls when the incident is closed.
  * **Panic management:** Incidents get loud fast. Keep the call calm, stop people from guessing out loud, and keep the bridge to people doing the work (drop spectators).
* **Containment / Tech Lead:** Hands on keyboard running the playbook, pulling logs, and executing containment.
  * **Check before pulling the plug:** Talk to the system owner before blindly powering off or disabling production servers. A hasty shutdown can wipe volatile memory evidence or cause a bigger outage than the attacker did.
* **Scribe:** Keeps the timestamped [`action-log-template.md`](../templates/action-log-template.md), records attacker IPs and IOCs, and tracks open questions. Even solo responders should jot timestamps in Notepad before clicking disable.

---

## 2. Severity Levels (Sev 1 to Sev 4)

Use your existing IT ticket priorities instead of inventing a second scale. Before setting the severity, ask the system owner one question: **"What's the worst thing that can happen here?"**

| Severity | What It Looks Like | Who Gets Pulled In | Leadership Updates |
| :--- | :--- | :--- | :--- |
| **Sev 1 (Critical)** | Active ransomware, admin or tenant-wide compromise, confirmed sensitive data theft, or a critical service down for everyone. | Incident Lead, Tech Lead, Scribe, IT Leadership, Legal, Cyber Insurance. | Every 1 to 2 hours until contained. |
| **Sev 2 (High)** | Single-user BEC with outbound phish ([PB-01](../playbooks/01-aitm-identity-compromise/README.md)), rogue Entra device ([PB-02](../playbooks/02-device-code-rogue-device/README.md)), or an exposed server with suspicious activity ([PB-03](../playbooks/03-nemesiis-iis-compromise/README.md)). | Incident Lead, Tech Lead, Scribe (notify IT Leadership). | Twice daily or at major milestones. |
| **Sev 3 (Medium)** | Phish click caught before sign-in, malware blocked by EDR on one host, or suspicious sign-in stopped by MFA. | Tech Lead / On-call. | Ticket summary or daily standup. |
| **Sev 4 (Low)** | Commodity spam, blocked port scan, or confirmed false positive. | Standard ticket queue. | Normal ticket closure. |

---

## 3. When to Call Legal & Cyber Insurance Now

Escalate to Legal and your cyber insurance breach coach immediately if any of these apply:

* **Possible data exposure:** Any exposure of employee, customer, resident, student, or regulated data (PII, PHI, PCI).
* **Wire fraud or financial theft:** Altered invoices, vendor bank-change scams, or unauthorized payment transfers.
* **Ransomware or extortion:** Encrypted systems, ransom notes, or data-theft threats.
* **Before any external notice:** Never send a public statement, customer notification, or partner breach notice without Legal reviewing the wording first.
* **Attorney-Client Privilege:** Ask Legal right away if the ticket, chat, and notes should be marked **Attorney-Client Privileged**.
