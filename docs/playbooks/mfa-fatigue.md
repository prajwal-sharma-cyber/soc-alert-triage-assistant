# Playbook: MFA fatigue (push bombing)

**MITRE ATT&CK:** T1621 MFA Request Generation

## Detect
Burst of MFA pushes user did not initiate; CRITICAL if one is approved — see [mfa-fatigue-detector](https://github.com/prajwal-sharma-cyber/mfa-fatigue-detector).

## Triage
How many pushes/denials, any approval, source IP/location of password login, account privilege.

## Contain
If approved: revoke sessions, reset password, re-register MFA. If denied: reset password anyway (attacker has it), block source, warn user never to approve unexpected pushes.

## Escalate
Escalate on any approval or privileged account. CRITICAL 15m if approved; HIGH 1h otherwise.

## Document
Timeline, indicators (IPs, hashes, accounts), severity reasoning, actions taken, prevention recommendation — in the ticket, every time.
