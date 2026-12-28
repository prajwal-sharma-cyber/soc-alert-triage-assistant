"""SLA ageing / escalation check for the SOC Alert Triage Assistant.

Triage assigns each alert a severity and an SLA (CRITICAL 15 min, HIGH 1 h,
MEDIUM 4 h, LOW next business day). This module answers the follow-up
question a shift lead asks every hour: which open alerts have already
breached their SLA, and how far should each one be escalated?

Escalation ladder (age as a multiple of the SLA):
    < 1x SLA   OK        - inside target
    1x - 2x    BREACHED  - notify the assignee and shift lead
    2x - 4x    ESCALATED - page the on-call / tier-2 analyst
    >= 4x      CRITICAL  - escalate to SOC manager / incident commander

Closed alerts (status closed/resolved) are never escalated. Timestamps must
be timezone-aware ISO 8601; naive or unparseable rows are reported as
problems, never silently dropped. Defensive queue management only.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime

SLA_MINUTES = {"CRITICAL": 15, "HIGH": 60, "MEDIUM": 240, "LOW": 24 * 60}
CLOSED = {"closed", "resolved", "done"}


def _parse(ts: str) -> datetime:
    dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("timestamp has no timezone")
    return dt


def check_sla(alerts: list[dict], now: datetime) -> tuple[list[dict], list[str]]:
    """Return (findings, problems). Findings are worst-first."""
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    findings, problems = [], []
    for i, a in enumerate(alerts):
        title = a.get("title") or f"alert #{i + 1}"
        if str(a.get("status", "open")).lower() in CLOSED:
            continue
        severity = str(a.get("severity", "")).upper()
        if severity not in SLA_MINUTES:
            problems.append(f"{title}: unknown severity {a.get('severity')!r}")
            continue
        try:
            created = _parse(a["timestamp"])
        except (KeyError, ValueError) as exc:
            problems.append(f"{title}: bad timestamp ({exc})")
            continue
        age_min = (now - created).total_seconds() / 60
        if age_min < 0:
            problems.append(f"{title}: timestamp is in the future")
            continue
        sla = SLA_MINUTES[severity]
        ratio = age_min / sla
        level = ("OK" if ratio < 1 else "BREACHED" if ratio < 2
                 else "ESCALATED" if ratio < 4 else "CRITICAL")
        findings.append({
            "title": title, "severity": severity,
            "assignee": a.get("assignee", "unassigned"),
            "age_minutes": round(age_min, 1), "sla_minutes": sla,
            "sla_ratio": round(ratio, 2), "escalation": level,
        })
    findings.sort(key=lambda f: f["sla_ratio"], reverse=True)
    return findings, problems


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Check open alerts against SLA ageing targets.")
    p.add_argument("file", help="JSON list of alerts (title, severity, timestamp, status, assignee)")
    p.add_argument("--now", help="ISO 8601 'now' (default: current UTC time)")
    args = p.parse_args(argv)
    alerts = json.load(open(args.file))
    now = _parse(args.now) if args.now else datetime.now().astimezone()
    findings, problems = check_sla(alerts, now)
    for f in findings:
        print(f"[{f['escalation']}] {f['severity']} '{f['title']}' "
              f"age {f['age_minutes']}m / SLA {f['sla_minutes']}m "
              f"({f['sla_ratio']}x) assignee={f['assignee']}")
    for prob in problems:
        print(f"problem: {prob}", file=sys.stderr)
    return 1 if any(f["escalation"] in ("ESCALATED", "CRITICAL") for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
