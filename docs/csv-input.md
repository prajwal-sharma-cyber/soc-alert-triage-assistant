# CSV input adapter

SIEM and EDR consoles often export CSV, not JSON. `src/csv_adapter.py`
normalises that export into the alert dictionaries the triage engine uses:

```bash
python src/csv_adapter.py data/sample_alerts.csv > alerts.json
python src/triage.py alerts.json
```

## Column mapping

| CSV column | Notes |
| --- | --- |
| `title`, `alert_type` | Required. Rows missing either are skipped and reported on stderr with their row number. |
| `asset`, `asset_type`, `user` | Default to `unknown` / `workstation` when blank. |
| `timestamp` | Passed through as written; keep the export's timezone. |
| `confirmed`, `internet_facing` | `true/false`, `yes/no` or `1/0`. Anything else skips the row with a reason. |

Headers are case-insensitive and extra columns are ignored, so a raw console
export usually works without editing. Skipped rows are never silently scored:
check stderr before trusting the queue order.
