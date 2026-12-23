# Playbook: Impossible travel

**MITRE ATT&CK:** T1078 Valid Accounts

## Detect
Two sign-ins whose distance/time implies >900 km/h — see [impossible-travel-detector](https://github.com/prajwal-sharma-cyber/impossible-travel-detector). Rule out corporate VPN egress first.

## Triage
Check VPN allowlist, device/IP reputation, MFA result, what the session accessed, ask user to confirm.

## Contain
Revoke sessions, force password reset + MFA re-check if unconfirmed, block malicious IP.

## Escalate
Escalate if privileged account, sensitive data accessed, or user denies activity. HIGH 1h.

## Document
Timeline, indicators (IPs, hashes, accounts), severity reasoning, actions taken, prevention recommendation — in the ticket, every time.
