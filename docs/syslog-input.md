# Syslog input adapter

`src/syslog_adapter.py` parses syslog-style exports (firewall, sshd, EDR)
into the same alert shape the CSV adapter produces, mapping message
keywords to severity: ransomware/encryption behaviour = CRITICAL, failed
passwords / impossible travel / MFA fatigue = HIGH, scans and blocks =
MEDIUM, everything else LOW for analyst review.

How to access / run:

```bash
git clone https://github.com/prajwal-sharma-cyber/soc-alert-triage-assistant.git
cd soc-alert-triage-assistant
python3 src/syslog_adapter.py data/sample_syslog.log
python3 -m pytest tests/test_syslog_adapter.py
```

Sample output:

```text
[HIGH] SYS-1 fw01/sshd: Failed password for admin from 203.0.113.9
[CRITICAL] SYS-2 ws22/edr: Ransomware encryption behaviour on file share
```

Unparseable lines are listed as SKIPPED with their line number — in triage,
a silently dropped log line can be the one that mattered. All sample data
is fictional; IPs are RFC 5737 documentation addresses.
