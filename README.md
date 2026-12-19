# CyberDocs: Free Cybersecurity Playbooks, Runbooks & IRP Guides

Open-source incident response playbooks, atomic runbooks, and IRP guides by **Alex Linos** ([alexlinos.com](https://alexlinos.com) · [alexlinos.dev](https://alexlinos.dev)), built alongside the **10-Min War Games** incident-response series.

---

## Repository Structure

| Directory | Purpose |
| :--- | :--- |
| [`irp-guides/`](irp-guides/README.md) | Org-level incident response plan (IRP) frameworks, escalation paths, and post-incident review guides. |
| [`playbooks/`](playbooks/README.md) | Scenario-driven, end-to-end incident response playbooks (each paired with templates and command packs). |
| [`runbooks/`](runbooks/README.md) | Short, single-purpose operational procedures reused across multiple playbooks. |
| [`templates/`](templates/README.md) | Reusable incident forms, action logs, and notification templates. |

---

## Playbook Catalog

| ID | Scenario | Companion Episode | Files |
| :--- | :--- | :--- | :--- |
| **PB-01** | *First 60 Minutes BEC Playbook: Phished Creds & MFA Token Theft (AiTM)* | [War Game #01](https://www.youtube.com/watch?v=FXnhcjtC8gU) | [Playbook](playbooks/01-aitm-identity-compromise/README.md) · [Action Log](playbooks/01-aitm-identity-compromise/action-log-template.md) · [PowerShell Pack](playbooks/01-aitm-identity-compromise/commands.ps1) |
| **PB-02** | *Rogue Entra ID Devices & Device Code Phishing (First 60 Minutes)* | [War Game #02](https://www.youtube.com/watch?v=1dBUgD7tTos) | [Playbook](playbooks/02-device-code-rogue-device/README.md) · [Action Log](playbooks/02-device-code-rogue-device/action-log-template.md) · [PowerShell Pack](playbooks/02-device-code-rogue-device/commands.ps1) |
| **PB-03** | *NemesIIS Web Server Compromise & Containment (First 60 Minutes)* | [War Game #03](https://www.youtube.com/watch?v=NniwYOcDknA) | [Playbook](playbooks/03-nemesiis-iis-compromise/README.md) · [Action Log](playbooks/03-nemesiis-iis-compromise/action-log-template.md) · [PowerShell Pack](playbooks/03-nemesiis-iis-compromise/commands.ps1) |

---

## Disclaimer

These documents are tactical field guides for IT and security practitioners. They do **not** replace formal legal counsel, cyber insurance notification requirements, regulatory reporting obligations, or external Digital Forensics & Incident Response (DFIR) when sensitive data exposure, ransomware, or financial/wire fraud is suspected.

Always test PowerShell commands in a non-production or test tenant before running them in a live incident.

---

## License

Released under the [MIT License](LICENSE). Free to download, adapt, and use for your organization.
