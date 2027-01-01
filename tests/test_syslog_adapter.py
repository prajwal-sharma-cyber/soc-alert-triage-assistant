import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from syslog_adapter import parse_lines, SAMPLE

def test_sample_severities():
    out = parse_lines(SAMPLE)
    assert [a["severity"] for a in out["alerts"]] == ["HIGH", "CRITICAL", "MEDIUM"]

def test_unparseable_line_reported_not_dropped():
    out = parse_lines(SAMPLE)
    assert len(out["skipped"]) == 1 and out["skipped"][0]["line"] == 4

def test_blank_lines_ignored():
    assert parse_lines(["", "  "]) == {"alerts": [], "skipped": []}

def test_unknown_message_is_low():
    out = parse_lines(["Jan  1 09:17:22 dc01 auth: user signed in normally"])
    assert out["alerts"][0]["severity"] == "LOW" and out["alerts"][0]["host"] == "dc01"
