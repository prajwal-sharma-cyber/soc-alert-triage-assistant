import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from csv_adapter import parse_csv_alerts

HEADER = "title,alert_type,asset,asset_type,user,timestamp,confirmed,internet_facing\n"


def test_parses_a_normal_row():
    alerts, problems = parse_csv_alerts(
        HEADER + "Ransomware behaviour,ransomware,FS-01,server,svc-backup,2026-12-25T09:00:00,yes,no\n"
    )
    assert problems == []
    assert alerts[0]["alert_type"] == "ransomware"
    assert alerts[0]["confirmed"] is True
    assert alerts[0]["internet_facing"] is False


def test_headers_are_case_insensitive_and_extra_columns_ignored():
    alerts, _ = parse_csv_alerts("Title,ALERT_TYPE,notes\nPort scan,port_scan,from SIEM export\n")
    assert alerts[0]["title"] == "Port scan"
    assert alerts[0]["asset"] == "unknown"


def test_rows_missing_required_values_are_reported_not_scored():
    alerts, problems = parse_csv_alerts(HEADER + ",phishing,WS-1,workstation,alice,,no,no\n")
    assert alerts == []
    assert "row 2" in problems[0]


def test_bad_boolean_skips_the_row_with_a_reason():
    alerts, problems = parse_csv_alerts(HEADER + "Phish,phishing,WS-1,workstation,alice,,maybe,no\n")
    assert alerts == []
    assert "confirmed" in problems[0]


def test_missing_required_column_is_an_error():
    alerts, problems = parse_csv_alerts("title,asset\nPhish,WS-1\n")
    assert alerts == []
    assert problems == ["missing required column: alert_type"]
