import argparse
import csv
import sys
from pathlib import Path
from .config import Rules
from .detect import analyze
from .parser import read_events
from .report import write_reports

def main(argv=None):
    parser = argparse.ArgumentParser(description="Analyze authentication logs and export security reports.")
    parser.add_argument("input", type=Path, help="Authentication CSV file")
    parser.add_argument("--output", type=Path, default=Path("reports/local"), help="Report destination")
    parser.add_argument("--config", type=Path, help="JSON rule settings")
    parser.add_argument("--strict", action="store_true", help="Exit with status 2 when any row is invalid")
    args = parser.parse_args(argv)
    try:
        if args.input.resolve() in {(args.output / name).resolve() for name in
                ("alerts.csv","alerts.json","flagged_sources.csv","row_errors.json","summary.json","security_report.md")}:
            raise ValueError("Input path conflicts with a report file")
        rules = Rules.from_file(args.config) if args.config else Rules()
        events, errors = read_events(args.input)
        alerts = analyze(events, rules)
        summary = write_reports(args.output, events, errors, alerts, rules)
    except (OSError, ValueError, csv.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(f"Processed {summary['processed_events']} events; {summary['invalid_rows']} invalid rows; "
          f"{summary['alert_count']} alerts across {summary['flagged_sources']} source addresses.")
    print(f"Reports: {args.output}")
    return 2 if args.strict and errors else 0

if __name__ == "__main__":
    raise SystemExit(main())
