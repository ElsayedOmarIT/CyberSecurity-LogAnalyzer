# Authentication log analyzer

Processes CSV authentication events, evaluates security rules, and exports alert details and a report for review. The CLI works locally using Python 3.11 or newer and requires no external packages.

## Run (Linux, macOS or Windows)

From the project root:

```sh
python3 -m log_analyzer data/authentication.csv --config config/rules.json --output reports/local --strict
```

To recreate the reference dataset and report files:

```sh
python3 scripts/generate_logs.py
python3 -m log_analyzer data/authentication.csv --config config/rules.json --output reports/sample --strict
python3 -m unittest discover -s tests -v
```

The default output directory is `reports/local`. The command exits 0 on success and 2 for file/configuration errors or rejected rows when `--strict` is enabled. Without strict mode, invalid rows are recorded and valid rows are still processed. Broken CSV structure or a wrong header stops processing.

## Input format

| Column | Description |
|---|---|
| event_id | Unique event identifier |
| timestamp | ISO 8601 timestamp with timezone |
| username | Account identifier |
| source_ip | IPv4 or IPv6 address |
| result | success or failure |
| service | vpn, ssh, webmail or identity |

Timestamps are normalized to UTC. Duplicate identifiers, missing fields, invalid addresses and unsupported outcomes are rejected. Load approved, sanitized logs only; raw account credentials are neither accepted nor needed. The included sample uses reserved documentation addresses (RFC 5737) and account aliases.

## Detection rules

| Rule | Default condition | Severity |
|---|---|---|
| repeated_failures | Five failures for a source-account pair within ten minutes | Medium |
| password_spray_pattern | Five distinct accounts with failures from the same source within ten minutes | High |
| success_after_failures | Successful login after five failures for the same source and account within 15 minutes | High |
| off_hours_success | Successful login before 06:00 UTC or at/after 22:00 UTC | Low |

Time windows include their exact boundary. The first two rules emit on a threshold crossing rather than for every additional failure. A successful login clears the source-account failure sequence; source-level spray evidence remains independent. The recovery alert includes the successful event in its evidence count. Configurable thresholds and business hours live in `config/rules.json`.

## Output

| File | Purpose |
|---|---|
| alerts.csv | Individual alert rows with source, account, trigger ID, severity and evidence range |
| alerts.json | Structured alert data |
| flagged_sources.csv | Aggregated source addresses and rule categories |
| summary.json | Counts, time coverage and settings |
| row_errors.json | Rejected line numbers and validation reasons |
| security_report.md | Human-readable analyst summary |

The [report](../reports/sample/security_report.md) and [alerts](../reports/sample/alerts.csv) were produced by executing the analyzer against the included dataset.

| Reference dataset result | Count |
|---|---:|
| Valid authentication events | 1,013 |
| Successful logins | 943 |
| Failed logins | 70 |
| Alerts | 4 |
| Flagged source addresses | 3 |

## Scheduled monitoring

On a Linux workstation, run the CLI against an authorized, complete authentication export on a regular interval. Keep exports and generated reports local, and review high-severity results before making any security changes. The script below wraps a single batch; it does not run network scans or change accounts.

```sh
bash scripts/analyze_batch.sh data/authentication.csv reports/local
```

A scheduling service can invoke the same command periodically. Use absolute paths when defining a scheduler job. Reprocessing an unchanged input produces identical reports; this is a batch tool, not a persistent streaming SIEM. A threshold match is not proof of compromise. Shared IP addresses, automated retries and legitimate after-hours work can all cause false positives. Tune thresholds for the environment and verify alerts using independent evidence.

See [architecture diagram](architecture.svg).
