import sys; sys.path.insert(0, "src")
from triage import score_alert, triage

def test_ransomware_critical():
    r = score_alert({"title":"Ransomware detected","asset_type":"server","confirmed":True})
    assert r["severity"] == "CRITICAL" and r["matches"][0]["mitre"].startswith("T1486")

def test_single_failed_login_low():
    assert score_alert({"title":"Single failed login"})["severity"] == "LOW"

def test_sorted_by_score():
    out = triage([{"title":"failed login"},{"title":"malware confirmed","confirmed":True}])
    assert out[0]["score"] > out[1]["score"]
