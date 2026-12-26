"""Write machine-readable alerts, source summaries, and a concise analyst report."""
import csv
import json
from collections import Counter, defaultdict
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

SEVERITY = {"low": 1, "medium": 2, "high": 3}
ALERT_COLUMNS = ("rule", "severity", "timestamp", "source_ip", "username", "event_count",
                 "unique_users", "first_event", "last_event", "trigger_event_id")
IP_COLUMNS = ("source_ip", "alert_count", "highest_severity", "rules")

def plain(value):
    if isinstance(value, datetime):
        return value.isoformat().replace("+00:00", "Z")
    return value

def alert_rows(alerts):
    return [{key: plain(value) for key, value in asdict(alert).items()} for alert in alerts]

def sources(alerts):
    grouped = defaultdict(list)
    for alert in alerts:
        grouped[alert.source_ip].append(alert)
    rows = [{"source_ip": ip, "alert_count": len(group),
             "highest_severity": max((alert.severity for alert in group), key=SEVERITY.get),
             "rules": ";".join(sorted({alert.rule for alert in group}))}
            for ip, group in grouped.items()]
    return sorted(rows, key=lambda row: (-SEVERITY[row["highest_severity"]], -row["alert_count"], row["source_ip"]))

def write_csv(path, columns, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

def write_reports(output: Path, events, errors, alerts, rules):
    output.mkdir(parents=True, exist_ok=True)
    rows = alert_rows(alerts)
    flagged = sources(alerts)
    counts = Counter(event.result for event in events)
    summary = {"processed_events": len(events), "invalid_rows": len(errors),
               "successful_logins": counts["success"], "failed_logins": counts["failure"],
               "alert_count": len(alerts), "flagged_sources": len(flagged),
               "severity_counts": {level: sum(alert.severity == level for alert in alerts) for level in ("high", "medium", "low")},
               "rule_counts": dict(sorted(Counter(alert.rule for alert in alerts).items())),
               "first_timestamp": plain(events[0].timestamp) if events else None,
               "last_timestamp": plain(events[-1].timestamp) if events else None,
               "thresholds": asdict(rules)}
    write_csv(output / "alerts.csv", ALERT_COLUMNS, rows)
    write_csv(output / "flagged_sources.csv", IP_COLUMNS, flagged)
    # Error reasons are stored in JSON, avoiding spreadsheet formula interpretation.
    (output / "row_errors.json").write_text(json.dumps([asdict(error) for error in errors], indent=2)+"\n", encoding="utf-8")
    (output / "alerts.json").write_text(json.dumps(rows, indent=2)+"\n", encoding="utf-8")
    (output / "summary.json").write_text(json.dumps(summary, indent=2)+"\n", encoding="utf-8")
    lines = ["# Authentication security report", "",
             f"Coverage (UTC): {summary['first_timestamp'] or 'N/A'} to {summary['last_timestamp'] or 'N/A'}", "",
             "| Measure | Count |", "|---|---:|"]
    for label, key in (("Valid events", "processed_events"), ("Invalid rows", "invalid_rows"),
                       ("Successful logins", "successful_logins"), ("Failed logins", "failed_logins"),
                       ("Alerts", "alert_count"), ("Flagged source addresses", "flagged_sources")):
        lines.append(f"| {label} | {summary[key]} |")
    lines += ["", "## Alerts by severity", "", "| High | Medium | Low |", "|---:|---:|---:|",
              "| " + " | ".join(str(summary["severity_counts"][level]) for level in ("high","medium","low")) + " |",
              "", "## Flagged source addresses", "", "| Source | Alerts | Highest severity | Rules |", "|---|---:|---|---|"]
    lines += [f"| {row['source_ip']} | {row['alert_count']} | {row['highest_severity']} | {row['rules'].replace(';', ', ')} |" for row in flagged]
    lines += ["", "## Analyst follow-up", "", "- Correlate high-severity events with identity provider records and approved access.",
              "- Check whether failed logins reflect mistyped credentials, normal travel, or an unauthorized attempt.",
              "- Treat alerts as signals for review, not proof of compromise."]
    (output / "security_report.md").write_text("\n".join(lines)+"\n", encoding="utf-8")
    return summary
