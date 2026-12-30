"""Shift-handover queue metrics for triaged SOC alerts (defensive, offline).

Input: list of alert dicts with severity, status and age_minutes.
Output: counts by severity, oldest open alert, and SLA-breach risk list,
so the next analyst starts with the risky items, not the loudest ones.
"""
SLA_MINUTES = {"CRITICAL": 15, "HIGH": 60, "MEDIUM": 240, "LOW": 1440}
OPEN_STATES = {"open", "new", "in_progress", "escalated"}

def queue_metrics(alerts):
    open_alerts = [a for a in alerts if str(a.get("status", "open")).lower() in OPEN_STATES]
    by_severity = {}
    for a in open_alerts:
        sev = str(a.get("severity", "LOW")).upper()
        by_severity[sev] = by_severity.get(sev, 0) + 1
    breach_risk = []
    for a in open_alerts:
        sev = str(a.get("severity", "LOW")).upper()
        age = a.get("age_minutes") or 0
        sla = SLA_MINUTES.get(sev, 1440)
        if age >= 0.75 * sla:  # flag before the breach, not after it
            breach_risk.append({"id": a.get("id"), "severity": sev,
                                "age_minutes": age, "sla_minutes": sla,
                                "breached": age >= sla})
    breach_risk.sort(key=lambda x: x["age_minutes"] / x["sla_minutes"], reverse=True)
    oldest = max(open_alerts, key=lambda a: a.get("age_minutes") or 0, default=None)
    return {"open_total": len(open_alerts), "by_severity": by_severity,
            "oldest_open": oldest.get("id") if oldest else None,
            "breach_risk": breach_risk}

def handover_line(metrics):
    counts = ", ".join(f"{k}:{v}" for k, v in sorted(metrics["by_severity"].items())) or "none"
    return (f"Handover: {metrics['open_total']} open ({counts}); "
            f"{len(metrics['breach_risk'])} at SLA risk; oldest open: {metrics['oldest_open']}")

if __name__ == "__main__":
    demo = [{"id": "A-1", "severity": "CRITICAL", "status": "open", "age_minutes": 12},
            {"id": "A-2", "severity": "HIGH", "status": "open", "age_minutes": 70},
            {"id": "A-3", "severity": "LOW", "status": "closed", "age_minutes": 900}]
    print(handover_line(queue_metrics(demo)))
