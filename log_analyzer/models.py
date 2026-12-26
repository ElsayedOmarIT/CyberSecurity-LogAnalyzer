from dataclasses import dataclass
from datetime import datetime
from typing import Optional

@dataclass(frozen=True)
class Event:
    event_id: str
    timestamp: datetime
    username: str
    source_ip: str
    result: str
    service: str

@dataclass(frozen=True)
class RowError:
    row: int
    reason: str

@dataclass(frozen=True)
class Alert:
    rule: str
    severity: str
    timestamp: datetime
    source_ip: str
    username: Optional[str]
    event_count: int
    unique_users: int
    first_event: datetime
    last_event: datetime
    trigger_event_id: str
