import sys; sys.path.insert(0, "src")
from datetime import datetime, timezone
from sla_escalation import check_sla

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)

def alert(title, severity, ts, status="open"):
    return {"title": title, "severity": severity, "timestamp": ts, "status": status}

def test_inside_sla_is_ok():
    f, p = check_sla([alert("a", "CRITICAL", "2026-12-28T11:50:00+00:00")], NOW)
    assert f[0]["escalation"] == "OK" and p == []

def test_breach_then_escalation_ladder():
    f, _ = check_sla([
        alert("breached", "HIGH", "2026-12-28T10:30:00+00:00"),    # 1.5x
        alert("escalated", "HIGH", "2026-12-28T09:00:00+00:00"),   # 3x
        alert("critical", "CRITICAL", "2026-12-28T10:00:00+00:00"), # 8x
    ], NOW)
    assert [x["escalation"] for x in f] == ["CRITICAL", "ESCALATED", "BREACHED"]

def test_closed_alerts_never_escalate():
    f, _ = check_sla([alert("old", "CRITICAL", "2026-12-20T00:00:00+00:00", "resolved")], NOW)
    assert f == []

def test_bad_rows_reported_not_dropped():
    f, p = check_sla([
        alert("naive", "HIGH", "2026-12-28T10:00:00"),
        alert("weird", "URGENT", "2026-12-28T10:00:00+00:00"),
        alert("future", "LOW", "2026-12-29T10:00:00+00:00"),
    ], NOW)
    assert f == [] and len(p) == 3

def test_timezone_offsets_respected():
    # 21:00 AEDT (+11) == 10:00 UTC, so a HIGH alert is 2h old at noon UTC.
    f, _ = check_sla([alert("melb", "HIGH", "2026-12-28T21:00:00+11:00")], NOW)
    assert f[0]["age_minutes"] == 120.0 and f[0]["escalation"] == "ESCALATED"
