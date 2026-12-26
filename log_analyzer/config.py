import json
from dataclasses import dataclass, fields
from pathlib import Path

@dataclass(frozen=True)
class Rules:
    failure_threshold: int = 5
    failure_window_minutes: int = 10
    spray_user_threshold: int = 5
    spray_window_minutes: int = 10
    recovery_failure_threshold: int = 5
    recovery_window_minutes: int = 15
    business_start_hour: int = 6
    business_end_hour: int = 22

    def __post_init__(self):
        for field in fields(self):
            value = getattr(self, field.name)
            if type(value) is not int:
                raise ValueError(f"{field.name} must be an integer")
        if min(self.failure_threshold, self.spray_user_threshold, self.recovery_failure_threshold) < 2:
            raise ValueError("Detection thresholds must be at least 2")
        if min(self.failure_window_minutes, self.spray_window_minutes, self.recovery_window_minutes) < 1:
            raise ValueError("Detection windows must be positive")
        if not 0 <= self.business_start_hour < self.business_end_hour <= 24:
            raise ValueError("Business hours must satisfy 0 <= start < end <= 24")

    @classmethod
    def from_file(cls, path: Path):
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Configuration must be a JSON object")
        unknown = set(raw) - {field.name for field in fields(cls)}
        if unknown:
            raise ValueError(f"Unknown configuration fields: {', '.join(sorted(unknown))}")
        return cls(**raw)
