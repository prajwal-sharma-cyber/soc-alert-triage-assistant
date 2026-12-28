# SLA ageing & escalation

Triage gives every alert a severity and an SLA. `src/sla_escalation.py`
checks the open queue against those targets so breached alerts get
escalated instead of quietly ageing — the classic way a real incident
sits unworked on a busy shift.

## Escalation ladder

| Age vs SLA | Level | Action |
|---|---|---|
| < 1x | OK | Work the queue normally |
| 1x–2x | BREACHED | Notify assignee + shift lead |
| 2x–4x | ESCALATED | Page on-call / tier-2 |
| >= 4x | CRITICAL | SOC manager / incident commander |

SLAs: CRITICAL 15 min, HIGH 1 h, MEDIUM 4 h, LOW 24 h (next business day).

## Run it

```bash
python3 src/sla_escalation.py data/sample_sla_alerts.json --now 2026-12-28T12:00:00+00:00
```

Exit code is 1 when anything is ESCALATED or CRITICAL, so it can gate a
cron job or chat-ops check. Closed/resolved alerts are skipped; rows with
naive timestamps, unknown severities or future timestamps are reported as
problems rather than silently dropped. All sample data is synthetic.
