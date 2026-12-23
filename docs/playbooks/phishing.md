# Playbook: Phishing

**MITRE ATT&CK:** T1566 Phishing (Initial Access)

## Detect
User report, gateway verdict, or [phishing-email-analyzer](https://github.com/prajwal-sharma-cyber/phishing-email-analyzer) flags: spoofed sender, SPF/DKIM/DMARC fail, look-alike domain, QR code, risky attachment.

## Triage
Confirm sender/domain look-alike, check who else received it, did anyone click/enter credentials/open attachment? Search mail logs for same sender/subject/hash.

## Contain
Purge message tenant-wide, block sender/domain/URL, reset credentials + revoke sessions for anyone who submitted them, isolate hosts that ran attachments.

## Escalate
Escalate to IR if credentials submitted, malware executed, or executive targeted. SLA: HIGH 1h, CRITICAL 15m if compromise confirmed.

## Document
Timeline, indicators (IPs, hashes, accounts), severity reasoning, actions taken, prevention recommendation — in the ticket, every time.
