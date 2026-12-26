# Cybersecurity Log Analyzer

A Python tool that reads authentication logs and flags suspicious login activity. It detects repeated failed logins, password-spraying patterns, successful logins after repeated failures, and off-hours access.

## What's included

- Authentication log parsing and configurable detection rules
- CSV and JSON alert exports, source summaries, and a security report
- 1,013 sample authentication records and 20 automated tests

## Getting started

Requires Python 3.11 or newer. Run from the project root:

```bash
python3 -m log_analyzer data/authentication.csv --config config/rules.json --output reports/local
python3 -m unittest discover -s tests -v
```

See the [usage instructions](docs/usage.md) and [example security report](reports/sample/security_report.md).
