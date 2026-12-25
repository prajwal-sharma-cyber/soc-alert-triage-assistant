"""CSV input adapter for the SOC Alert Triage Assistant.

Many SIEM/EDR consoles export alerts as CSV rather than JSON. This adapter
normalises a CSV export into the same alert dictionaries the triage engine
already consumes, so a tier-1 analyst can feed either format into the queue.

Expected columns (case-insensitive, extra columns are ignored):
    title, alert_type, asset, asset_type, user, timestamp, confirmed,
    internet_facing

Boolean columns accept true/false, yes/no, 1/0. Rows missing a title or
alert_type are skipped and reported, never silently scored.
"""
from __future__ import annotations

import csv
import io
import json
import sys

_TRUE = {"true", "yes", "y", "1"}
_FALSE = {"false", "no", "n", "0", ""}


def _parse_bool(value: str, field: str) -> bool:
    v = (value or "").strip().lower()
    if v in _TRUE:
        return True
    if v in _FALSE:
        return False
    raise ValueError(f"unrecognised boolean for {field}: {value!r}")


def parse_csv_alerts(text: str) -> tuple[list[dict], list[str]]:
    """Return (alerts, problems). Problems name the skipped row numbers."""
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        return [], ["empty CSV: no header row"]
    fields = {f.strip().lower(): f for f in reader.fieldnames if f}
    for required in ("title", "alert_type"):
        if required not in fields:
            return [], [f"missing required column: {required}"]

    alerts, problems = [], []
    for lineno, row in enumerate(reader, start=2):
        def get(name: str) -> str:
            return (row.get(fields[name]) or "").strip() if name in fields else ""

        title, alert_type = get("title"), get("alert_type")
        if not title or not alert_type:
            problems.append(f"row {lineno}: skipped, missing title or alert_type")
            continue
        try:
            alert = {
                "title": title,
                "alert_type": alert_type.lower().replace(" ", "_"),
                "asset": get("asset") or "unknown",
                "asset_type": (get("asset_type") or "workstation").lower(),
                "user": get("user") or "unknown",
                "timestamp": get("timestamp"),
                "confirmed": _parse_bool(get("confirmed"), "confirmed"),
                "internet_facing": _parse_bool(get("internet_facing"), "internet_facing"),
            }
        except ValueError as exc:
            problems.append(f"row {lineno}: skipped, {exc}")
            continue
        alerts.append(alert)
    return alerts, problems


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python src/csv_adapter.py alerts.csv > alerts.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8-sig", newline="") as fh:
        alerts, problems = parse_csv_alerts(fh.read())
    for problem in problems:
        print(problem, file=sys.stderr)
    print(json.dumps(alerts, indent=2))
    return 0 if alerts else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
