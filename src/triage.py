"""SOC alert triage assistant: score alert JSON, map to MITRE ATT&CK, recommend next steps.

Defensive tool. Input: a JSON list of alerts exported from a SIEM/EDR (synthetic sample included).
"""
import argparse, json, sys
from collections import Counter

RULES = [
    # keyword, points, mitre, tactic, action
    ("ransomware", 50, "T1486 Data Encrypted for Impact", "Impact", "Isolate host, preserve evidence, escalate to IR immediately"),
    ("malware", 40, "T1204 User Execution", "Execution", "Isolate host if authorised, collect hash/EDR timeline, hunt for same hash"),
    ("phishing", 35, "T1566 Phishing", "Initial Access", "Quarantine message, search mailbox, check clicks/credential entry"),
    ("brute force", 35, "T1110.001 Password Guessing", "Credential Access", "Check success after failures, lock/reset account, block source if approved"),
    ("password spray", 35, "T1110.003 Password Spraying", "Credential Access", "Identify targeted accounts, force resets, review MFA enrolment"),
    ("mfa fatigue", 40, "T1621 MFA Request Generation", "Credential Access", "Contact user, revoke sessions, reset password, enable number matching"),
    ("impossible travel", 30, "T1078 Valid Accounts", "Persistence", "Verify with user, revoke sessions, review sign-in risk"),
    ("privilege escalation", 40, "T1068 Exploitation for Privilege Escalation", "Privilege Escalation", "Disable account/session, capture process tree, escalate"),
    ("new admin", 35, "T1136 Create Account", "Persistence", "Verify change ticket, disable unauthorised account, audit group changes"),
    ("dns tunnel", 35, "T1071.004 DNS", "Command and Control", "Identify host/process, block domain, hunt related queries"),
    ("port scan", 20, "T1046 Network Service Discovery", "Discovery", "Identify source owner, check exposed services, watch for follow-on access"),
    ("failed login", 10, "T1110 Brute Force", "Credential Access", "Baseline check: single failures are usually noise; correlate by source/user"),
]
ASSET_POINTS = {"domain controller": 25, "server": 15, "executive": 15, "finance": 10, "workstation": 5}

def score_alert(alert):
    text = " ".join(str(alert.get(k, "")) for k in ("title", "description", "category")).lower()
    score, matches = 0, []
    for kw, pts, mitre, tactic, action in RULES:
        if kw in text:
            score += pts; matches.append({"keyword": kw, "mitre": mitre, "tactic": tactic, "action": action})
    asset = str(alert.get("asset_type", "")).lower()
    for k, pts in ASSET_POINTS.items():
        if k in asset: score += pts
    if alert.get("internet_facing"): score += 10
    if alert.get("confirmed"): score += 15
    severity = "CRITICAL" if score >= 70 else "HIGH" if score >= 45 else "MEDIUM" if score >= 25 else "LOW"
    sla = {"CRITICAL": "15 min", "HIGH": "1 hour", "MEDIUM": "4 hours", "LOW": "next business day"}[severity]
    return {**alert, "score": score, "severity": severity, "sla": sla, "matches": matches,
            "next_steps": [m["action"] for m in matches] or ["Review context, baseline against asset history, document and close or escalate"]}

def triage(alerts):
    return sorted((score_alert(a) for a in alerts), key=lambda a: -a["score"])

def report(results):
    lines = ["# SOC Alert Triage Report", ""]
    counts = Counter(r["severity"] for r in results)
    lines.append("Summary: " + ", ".join(f"{k} {counts.get(k,0)}" for k in ("CRITICAL","HIGH","MEDIUM","LOW")))
    for r in results:
        lines += ["", f"## [{r['severity']} · score {r['score']} · SLA {r['sla']}] {r.get('title','(untitled)')}",
                  f"- Asset: {r.get('asset','?')} ({r.get('asset_type','?')}) · User: {r.get('user','?')}"]
        for m in r["matches"]: lines.append(f"- MITRE: {m['mitre']} ({m['tactic']})")
        lines.append("- Next steps:")
        lines += [f"  1. {s}" for s in r["next_steps"]]
    return "\n".join(lines) + "\n"

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("input", help="JSON file containing a list of alerts")
    p.add_argument("--report", help="write Markdown report to this path")
    p.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    a = p.parse_args(argv)
    with open(a.input) as f: alerts = json.load(f)
    results = triage(alerts)
    out = json.dumps(results, indent=2) if a.json else report(results)
    if a.report:
        with open(a.report, "w") as f: f.write(out)
    print(out)
    return 1 if any(r["severity"] in ("CRITICAL", "HIGH") for r in results) else 0

if __name__ == "__main__":
    sys.exit(main())
