# Shift handover metrics

`src/queue_metrics.py` summarises a triaged queue for the next analyst:
open counts by severity, the oldest open alert, and alerts at 75%+ of
their SLA (CRITICAL 15 min, HIGH 60, MEDIUM 240, LOW next business day),
so breach risk is visible before the breach.

## How to access / run
```bash
git clone https://github.com/prajwal-sharma-cyber/soc-alert-triage-assistant.git
cd soc-alert-triage-assistant
python3 src/queue_metrics.py
python3 -m pytest tests/test_queue_metrics.py -q
```
Sample output: `Handover: 2 open (CRITICAL:1, HIGH:1); 2 at SLA risk; oldest open: A-2`
