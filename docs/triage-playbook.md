# Triage playbook

How to work the queue this tool produces:

1. **CRITICAL (15 min SLA)** — call the on-call lead while you isolate/contain. Preserve evidence first: memory image if available, EDR timeline export, relevant logs.
2. **HIGH (1 h SLA)** — validate the alert (is the behaviour expected for this user/asset?), check for related alerts on the same user/host, then contain or escalate with evidence attached.
3. **MEDIUM (4 h SLA)** — enrich: asset owner, recent changes, threat-intel lookup on hashes/IPs/domains.
4. **LOW (next business day)** — batch-review for patterns; tune the rule if it is consistently benign.

## Tuning notes
- Raise asset weight for internet-facing servers in your environment.
- If phishing alerts dominate, split user-reported phish from gateway-detected phish.
- Review SLA misses weekly; adjust scoring, not just headcount.

## Escalation template
`[Severity] alert on <asset> / <user> at <time>. Evidence: <link>. Actions taken: <...>. Ask: <decision needed>.`
