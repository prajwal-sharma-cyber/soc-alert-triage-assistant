"""Collapse repeated alerts into one incident before triage.

SIEM/EDR queues often contain the same alert many times (one per host scan,
one per failed login, one per MFA push). Working each copy wastes analyst
time and hides how widespread the activity is. This module groups alerts
that share a fingerprint -- normalised title, asset and user -- when they
occur close together, and returns one merged alert per group with a count
and first/last seen times. Feed the result into triage.triage().

Alerts may carry an ISO-8601 "timestamp"; alerts without one are grouped
regardless of time. Defensive use on your own alert exports only.
"""
import re
from datetime import datetime, timedelta


def _parse(ts):
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def fingerprint(alert):
    """Stable key for 'the same alert again'. Numbers are stripped so
    '14 MFA pushes' and '20 MFA pushes' group together."""
    title = re.sub(r"\d+", "#", str(alert.get("title", "")).lower())
    title = re.sub(r"\s+", " ", title).strip()
    return (title, str(alert.get("asset", "")).lower(), str(alert.get("user", "")).lower())


def dedupe_alerts(alerts, window_minutes=60):
    """Merge alerts with the same fingerprint occurring within the window.

    A new group starts when the gap since the previous alert in the group
    exceeds window_minutes, so a recurrence hours later stays visible as a
    separate incident instead of being silently swallowed.
    """
    window = timedelta(minutes=window_minutes)
    groups = {}
    order = []
    for alert in sorted(alerts, key=lambda a: _parse(a.get("timestamp")) or datetime.min):
        key = fingerprint(alert)
        when = _parse(alert.get("timestamp"))
        group = groups.get(key)
        if group is None or (when and group["_last"] and when - group["_last"] > window):
            group = {**alert, "count": 0, "first_seen": alert.get("timestamp"),
                     "last_seen": alert.get("timestamp"), "_last": when}
            groups[key] = group
            order.append(group)
        group["count"] += 1
        group["last_seen"] = alert.get("timestamp") or group["last_seen"]
        if when:
            group["_last"] = when
        # A confirmed copy confirms the whole incident.
        if alert.get("confirmed"):
            group["confirmed"] = True
    for group in order:
        group.pop("_last", None)
    return order
