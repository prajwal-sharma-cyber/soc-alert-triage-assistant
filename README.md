# SOC Alert Triage Assistant

![python](https://img.shields.io/badge/python-3.10%2B-blue) ![license](https://img.shields.io/badge/license-MIT-green)

A defensive Python CLI that takes a JSON export of SIEM/EDR alerts and does the first pass a tier-1 SOC analyst makes: **scores severity, maps each alert to MITRE ATT&CK, assigns an SLA, and lists concrete next steps** — sorted so the queue is worked in the right order.

## How to access this project

**Who it's for:** SOC analysts, IT support staff moving into security, and hiring managers who want to see tier-1 triage reasoning.

**You need:** Python 3.10+; standard library only (pytest only for tests).

1. Open the repository on GitHub and read this README top to bottom — the sample output below shows what you should see.
2. Clone it and run the included synthetic sample (no real data needed):

```bash
git clone https://github.com/prajwal-sharma-cyber/soc-alert-triage-assistant.git
cd soc-alert-triage-assistant
python src/triage.py data/sample_alerts.json
```

3. Compare your terminal output with **Sample output** below, then explore the linked `docs/` guides and run the tests (`python -m pytest -q` where tests are included).

## Why this project
Alert queues fail when everything looks urgent. This tool makes triage explainable: every point comes from a visible rule (attack type, asset criticality, internet exposure, confirmation), so an analyst can defend *why* an alert is CRITICAL and what happens next.

## Features
- Rule-based scoring for ransomware, malware, phishing, brute force, password spraying, MFA fatigue, impossible travel, privilege escalation, rogue admin accounts, DNS tunnelling and port scans
- MITRE ATT&CK technique + tactic mapping per alert
- Asset weighting (domain controllers and servers outrank workstations)
- Severity bands with response SLAs (CRITICAL 15 min → LOW next business day)
- Alert deduplication (`src/dedupe.py`): repeated copies of the same alert collapse into one incident with count and first/last seen — see [docs/deduplication.md](docs/deduplication.md)
- Markdown report or JSON output; exit code 1 when HIGH/CRITICAL alerts exist (pipeline-friendly)
- Synthetic sample data only; standard library only; pytest tests

## Quick start
```bash
git clone https://github.com/prajwal-sharma-cyber/soc-alert-triage-assistant.git
cd soc-alert-triage-assistant
python src/triage.py data/sample_alerts.json
python src/triage.py data/sample_alerts.json --report reports/triage.md
python -m pytest -q
```

## Sample output
```text
# SOC Alert Triage Report
Summary: CRITICAL 1, HIGH 3, MEDIUM 0, LOW 1

## [CRITICAL · score 80 · SLA 15 min] Ransomware encryption behaviour detected
- Asset: FS-01 (server) · User: svc-backup
- MITRE: T1486 Data Encrypted for Impact (Impact)
- Next steps:
  1. Isolate host, preserve evidence, escalate to IR immediately
```

## SOC playbooks
Five one-page tier-1 playbooks (Detect → Triage → Contain → Escalate): [phishing](docs/playbooks/phishing.md) · [brute force & spraying](docs/playbooks/brute-force-password-spray.md) · [malware](docs/playbooks/malware.md) · [impossible travel](docs/playbooks/impossible-travel.md) · [MFA fatigue](docs/playbooks/mfa-fatigue.md) — index: [docs/playbooks](docs/playbooks/README.md).

## CSV input

SIEM/EDR exports are often CSV, not JSON. `src/csv_adapter.py` normalises a
CSV export into the alert format the triage engine consumes, reporting any
skipped rows instead of silently scoring them:

```bash
python src/csv_adapter.py data/sample_alerts.csv > alerts.json
python src/triage.py alerts.json
```

Column mapping and defaults: [docs/csv-input.md](docs/csv-input.md).

## SLA ageing & escalation

Check the open queue against triage SLAs (CRITICAL 15 min, HIGH 1 h,
MEDIUM 4 h, LOW 24 h) and escalate breached alerts before they age out:

```bash
python3 src/sla_escalation.py data/sample_sla_alerts.json --now 2026-12-28T12:00:00+00:00
```

Sample output:

```text
[CRITICAL] CRITICAL 'Ransomware encryption behaviour' age 120.0m / SLA 15m (8.0x) assignee=tier1-a
[BREACHED] HIGH 'Impossible travel sign-in' age 90.0m / SLA 60m (1.5x) assignee=tier1-b
[OK] MEDIUM 'Port scan from internal host' age 60.0m / SLA 240m (0.25x) assignee=tier1-a
```

See [docs/sla-escalation.md](docs/sla-escalation.md) for the escalation ladder.

## Skills demonstrated
SOC triage workflow · MITRE ATT&CK · severity/SLA reasoning · Python CLI design · testing

## Roadmap
- [x] CSV input adapter (`src/csv_adapter.py`) and Syslog adapter (`src/syslog_adapter.py`)
- [x] Deduplication of repeated alerts into one incident (`src/dedupe.py`)
- [ ] Configurable scoring weights via YAML

## Author
Prajwal Sharma — Master of Computing (Cyber Security), Southern Cross University (2026) · Melbourne, Australia · [LinkedIn](https://www.linkedin.com/in/prajwal-sharma-503435175)

## Shift handover metrics (new)
`src/queue_metrics.py` turns the triaged queue into a one-line handover:
open counts by severity, oldest open alert, and SLA-breach risk flagged at
75% of SLA. Run `python3 src/queue_metrics.py` — sample output:
`Handover: 2 open (CRITICAL:1, HIGH:1); 2 at SLA risk; oldest open: A-2`.
See [docs/shift-handover.md](docs/shift-handover.md).

## Syslog input adapter (new)
`src/syslog_adapter.py` parses syslog exports into triage alerts with
keyword-based severity; unparseable lines are reported, never dropped.
Run `python3 src/syslog_adapter.py data/sample_syslog.log` — sample output:
`[CRITICAL] SYS-2 ws22/edr: Ransomware encryption behaviour on file share`.
See [docs/syslog-input.md](docs/syslog-input.md).
