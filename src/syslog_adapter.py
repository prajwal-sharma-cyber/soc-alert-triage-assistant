"""Syslog input adapter: turn syslog-style lines into triage alerts (offline).

Parses RFC 3164-ish lines ("Jan  1 09:14:02 host app[pid]: message") and
maps priority keywords in the message to a severity, so firewall/auth syslog
exports can feed the same queue as the CSV adapter. Unparseable lines are
reported in `skipped`, never silently dropped.
"""
import re, sys
LINE = re.compile(r"^(?P<ts>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<app>[\w./-]+)(?:\[\d+\])?:\s*(?P<msg>.*)$")
KEYWORDS = [("CRITICAL", ("ransomware", "encryption behaviour", "domain admin added")),
            ("HIGH", ("failed password", "authentication failure", "impossible travel", "mfa fatigue")),
            ("MEDIUM", ("port scan", "denied", "blocked"))]

def severity_for(msg):
    low = msg.lower()
    for sev, words in KEYWORDS:
        if any(w in low for w in words):
            return sev
    return "LOW"

def parse_lines(lines):
    alerts, skipped = [], []
    for i, raw in enumerate(lines, 1):
        m = LINE.match(raw.strip())
        if not m:
            if raw.strip():
                skipped.append({"line": i, "text": raw.strip()[:80]})
            continue
        alerts.append({"id": f"SYS-{i}", "timestamp": m["ts"], "host": m["host"],
                       "source": m["app"], "title": m["msg"][:90],
                       "severity": severity_for(m["msg"])})
    return {"alerts": alerts, "skipped": skipped}

SAMPLE = ["Jan  1 09:14:02 fw01 sshd[812]: Failed password for admin from 203.0.113.9",
          "Jan  1 09:15:40 ws22 edr[44]: Ransomware encryption behaviour on file share",
          "Jan  1 09:16:01 fw01 kernel: port scan blocked from 198.51.100.7",
          "this is not a syslog line"]

if __name__ == "__main__":
    lines = open(sys.argv[1]).read().splitlines() if len(sys.argv) > 1 else SAMPLE
    out = parse_lines(lines)
    for a in out["alerts"]:
        print(f"[{a['severity']}] {a['id']} {a['host']}/{a['source']}: {a['title']}")
    for s in out["skipped"]:
        print(f"[SKIPPED line {s['line']}] {s['text']}")
