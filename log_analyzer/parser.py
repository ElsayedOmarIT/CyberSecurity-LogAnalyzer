"""Parse authentication CSV records without accepting unvalidated fields."""
import csv
import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path
from .models import Event, RowError

COLUMNS = ("event_id", "timestamp", "username", "source_ip", "result", "service")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}")
SERVICES = {"vpn", "ssh", "webmail", "identity"}

def parse_timestamp(value):
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None or stamp.utcoffset() is None:
        raise ValueError("timestamp must include timezone")
    return stamp.astimezone(timezone.utc)

def read_events(path: Path):
    events, errors, seen = [], [], set()
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle, strict=True)
        if reader.fieldnames is None or tuple(reader.fieldnames) != COLUMNS:
            raise ValueError("CSV header must be " + ",".join(COLUMNS))
        for row in reader:
            line = reader.line_num
            try:
                if None in row or any(value is None or not value.strip() for value in row.values()):
                    raise ValueError("missing or extra field")
                values = {key: value.strip() for key, value in row.items()}
                if not IDENTIFIER.fullmatch(values["event_id"]):
                    raise ValueError("invalid event ID")
                if values["event_id"] in seen:
                    raise ValueError("duplicate event ID")
                if not IDENTIFIER.fullmatch(values["username"]):
                    raise ValueError("invalid username")
                timestamp = parse_timestamp(values["timestamp"])
                source_ip = str(ipaddress.ip_address(values["source_ip"]))
                if values["result"] not in {"success", "failure"}:
                    raise ValueError("invalid result")
                if values["service"] not in SERVICES:
                    raise ValueError("unknown service")
                events.append(Event(values["event_id"], timestamp, values["username"],
                                    source_ip, values["result"], values["service"]))
                seen.add(values["event_id"])
            except (ValueError, TypeError) as exc:
                errors.append(RowError(line, str(exc)))
    return sorted(events, key=lambda event: (event.timestamp, event.event_id)), errors
