import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from queue_metrics import queue_metrics, handover_line

def test_counts_open_only():
    m = queue_metrics([{"id": "1", "severity": "HIGH", "status": "open", "age_minutes": 5},
                       {"id": "2", "severity": "HIGH", "status": "closed", "age_minutes": 5}])
    assert m["open_total"] == 1 and m["by_severity"] == {"HIGH": 1}

def test_breach_risk_flags_at_75_percent_and_breach():
    m = queue_metrics([{"id": "1", "severity": "CRITICAL", "status": "open", "age_minutes": 12},
                       {"id": "2", "severity": "HIGH", "status": "open", "age_minutes": 70},
                       {"id": "3", "severity": "LOW", "status": "open", "age_minutes": 10}])
    ids = [x["id"] for x in m["breach_risk"]]
    assert set(ids) == {"1", "2"}
    assert [x for x in m["breach_risk"] if x["id"] == "2"][0]["breached"] is True

def test_empty_queue_handover():
    assert "0 open" in handover_line(queue_metrics([]))
