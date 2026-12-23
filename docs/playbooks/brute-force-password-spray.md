# Playbook: Brute force & password spraying

**MITRE ATT&CK:** T1110.001 / T1110.003 (Credential Access)

## Detect
Many failures from one IP: one account (guessing) or many accounts few tries each (spraying — dodges lockout).

## Triage
Any success? Which accounts targeted — privileged/dormant? Source still active? Correlate with impossible travel / MFA fatigue.

## Contain
Block/rate-limit source, force reset targeted accounts, revoke sessions on any success, enable/tune MFA + lockout.

## Escalate
Escalate immediately on success-after-failures or privileged target. HIGH 1h; CRITICAL 15m if success confirmed.

## Document
Timeline, indicators (IPs, hashes, accounts), severity reasoning, actions taken, prevention recommendation — in the ticket, every time.
