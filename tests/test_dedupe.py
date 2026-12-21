import sys; sys.path.insert(0, "src")
from dedupe import dedupe_alerts, fingerprint
from triage import triage

def test_repeated_alerts_collapse_with_count():
    alerts = [{"title": f"MFA fatigue: {n} push requests in 10 minutes",
               "asset": "LAPTOP-221", "user": "a.nguyen",
               "timestamp": f"2026-12-21T09:{10+i:02d}:00"} for i, n in enumerate((14, 18, 20))]
    out = dedupe_alerts(alerts)
    assert len(out) == 1
    assert out[0]["count"] == 3
    assert out[0]["first_seen"] == "2026-12-21T09:10:00"
    assert out[0]["last_seen"] == "2026-12-21T09:12:00"

def test_recurrence_after_window_stays_separate():
    alerts = [{"title": "Failed login", "asset": "LAPTOP-1", "user": "t.lee",
               "timestamp": "2026-12-21T09:00:00"},
              {"title": "Failed login", "asset": "LAPTOP-1", "user": "t.lee",
               "timestamp": "2026-12-21T15:00:00"}]
    assert len(dedupe_alerts(alerts, window_minutes=60)) == 2

def test_different_asset_or_user_not_merged():
    alerts = [{"title": "Malware detected", "asset": "PC-1", "user": "a"},
              {"title": "Malware detected", "asset": "PC-2", "user": "a"},
              {"title": "Malware detected", "asset": "PC-1", "user": "b"}]
    assert len(dedupe_alerts(alerts)) == 3

def test_confirmed_copy_confirms_group_and_scores():
    alerts = [{"title": "Ransomware encryption behaviour detected",
               "asset": "FS-01", "asset_type": "server", "user": "svc-backup"},
              {"title": "Ransomware encryption behaviour detected",
               "asset": "FS-01", "asset_type": "server", "user": "svc-backup",
               "confirmed": True}]
    merged = dedupe_alerts(alerts)
    assert merged[0]["confirmed"] is True
    assert triage(merged)[0]["severity"] == "CRITICAL"

def test_fingerprint_ignores_numbers_and_case():
    a = {"title": "14 FAILED logins", "asset": "PC-1", "user": "A"}
    b = {"title": "20 failed logins", "asset": "pc-1", "user": "a"}
    assert fingerprint(a) == fingerprint(b)
