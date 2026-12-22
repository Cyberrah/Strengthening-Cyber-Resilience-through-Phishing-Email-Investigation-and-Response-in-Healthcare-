# MediSure Tier 1 phishing case record

Case reference: MSH-2024-0912. Retrospective documentation of a simulated vendor-invoice lure, not a production incident ticket.

## Triage decision

- Reported receipt: 9 September 2024, 07:14:52 UTC (sample header).
- Investigation enrichment: 16 November 2026; MXToolbox and VirusTotal.
- Classification: targeted vendor-invoice phishing simulation; high confidence in lure classification based on failed authentication, mismatched payment destinations and misleading attachment type.
- Suggested live-case urgency: high for assessment because USD 18,740 is demanded within 24 hours and the lure threatens supply continuity; final incident severity depends on verified scope and impact.
- Actual impact: unknown. No evidence of final mailbox disposition, user interaction, credential disclosure, payment or data exposure.

## Indicator register

Treat values as investigation pivots, not a blanket blocklist. Hostnames are defanged; do not visit the original destinations.

| Indicator | Role | Observed evidence | Assessment |
|---|---|---|---|
| medequip-billing-review.thebandalisty[.]com | HTML payment destination | 8/92 vendors flagged it on 16 Nov 2026; [lookup](../evidence/virustotal-html-payment-host.webp) | Suspicious, strong pivot; verify scope before blocking. |
| medequip-billing-review.secure-invoicepay[.]com | Plain-text payment destination | 0/92 flagged on 16 Nov 2026; [lookup](../evidence/virustotal-plaintext-payment-host.webp) | Unverified; zero detections do not establish safety. |
| thebandalisty[.]com | Tracking image host | HTML source contained image path /o/MSH20240912.gif | Presence observed; retrieval unverified. |
| medequip-invoices[.]com | Envelope sender domain | SPF fail in sample; [later SPF lookup](../evidence/mxtoolbox-spf.webp) | Sender/investigation pivot; present-day DNS does not establish historical delivery. |
| medequip-solutions[.]com | Displayed From domain | DMARC fail in sample; [later DMARC lookup](../evidence/mxtoolbox-dmarc.webp) | Impersonated identity context; not automatically malicious. |
| 0bf21e8fa749d22699d9333ef244710492a689e15c5ea3f34537c64c319f575c | Decoded HTML attachment SHA-256 as documented | [VirusTotal hash lookup](../evidence/virustotal-attachment-hash.webp) yielded no file detection result | File safety unverified; preserve sample and acquisition context privately. |
| 192.168.0.50 | Private source address in simulated header | Received hop | Internal context; no public IP reputation inference. |

## Proposed live-case handoff and closure criteria

| Evidence to request | Suggested owner | Decision enabled |
|---|---|---|
| Mail trace and quarantine/removal audit, scoped using Message-ID and invoice reference | Messaging team / SOC | Determine affected recipients and final disposition. |
| URL protection, proxy and user-context records | SOC / network security | Distinguish user navigation from automated scans or tracking requests. |
| Endpoint file activity and process telemetry | Tier 2 / endpoint team | Determine whether the attachment was opened or led to execution. |
| Identity and application audit logs | Identity team / Tier 2 | Check for suspected credential compromise and relevant access. |
| Independent vendor verification and payment records | Accounts Payable | Confirm whether payment was attempted or completed; hold payment if appropriate. |

If a live case suggests credential compromise, endpoint execution, financial loss or possible patient-data exposure, escalate through the relevant incident response procedure. Record ownership, timestamps, impact, approval and verification of each action. No actions above were performed in a production environment. The training email investigation is complete for supplied evidence; a live case would require verified scope and appropriate disposition before closure.

MITRE ATT&CK: T1566.002 describes the simulated link-based lure. A misleading HTML attachment is present; any user-execution technique or credential theft outcome is unverified. Do not attribute a threat actor.

Evidence follow-up: preserve the original EML and acquisition hash privately; collect and verify a sanitised header extract and attachment metadata for public review. Any newly acquired or mock telemetry must be dated and labelled separately.
