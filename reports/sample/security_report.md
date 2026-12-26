# Authentication security report

Coverage (UTC): 2026-01-01T08:00:00Z to 2026-01-12T11:05:00Z

| Measure | Count |
|---|---:|
| Valid events | 1013 |
| Invalid rows | 0 |
| Successful logins | 943 |
| Failed logins | 70 |
| Alerts | 4 |
| Flagged source addresses | 3 |

## Alerts by severity

| High | Medium | Low |
|---:|---:|---:|
| 2 | 1 | 1 |

## Flagged source addresses

| Source | Alerts | Highest severity | Rules |
|---|---:|---|---|
| 198.51.100.20 | 2 | high | repeated_failures, success_after_failures |
| 198.51.100.30 | 1 | high | password_spray_pattern |
| 203.0.113.42 | 1 | low | off_hours_success |

## Analyst follow-up

- Correlate high-severity events with identity provider records and approved access.
- Check whether failed logins reflect mistyped credentials, normal travel, or an unauthorized attempt.
- Treat alerts as signals for review, not proof of compromise.
