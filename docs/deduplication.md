# Alert deduplication

`src/dedupe.py` collapses repeated copies of the same alert into one
incident before scoring, so the queue shows *how many distinct problems*
there are and *how often* each fired, instead of pages of duplicates.

## How grouping works

- Fingerprint = normalised title (numbers stripped, so "14 MFA pushes" and
  "20 MFA pushes" match) + asset + user. A different host or user is a
  different incident, even with the same title.
- Alerts with an ISO-8601 `timestamp` only merge when each copy lands
  within `window_minutes` (default 60) of the previous one. A recurrence
  hours later starts a new incident, because "it came back" is itself a
  signal an analyst should see.
- The merged alert keeps `count`, `first_seen` and `last_seen`, and is
  marked `confirmed` if any copy was.

## Use

```python
import json, sys
sys.path.insert(0, "src")
from dedupe import dedupe_alerts
from triage import triage, report

alerts = json.load(open("data/sample_alerts.json"))
print(report(triage(dedupe_alerts(alerts))))
```

## Analyst notes

- A high `count` on a LOW alert (for example hundreds of failed logins
  from one host) is worth a second look: volume can be the story even when
  a single event is noise. Correlate by source IP before closing.
- Deduplication is not suppression. Nothing is deleted; the count and time
  range stay on the merged incident for the ticket.
