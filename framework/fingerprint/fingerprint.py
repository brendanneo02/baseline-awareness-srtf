# Core fingerprint data structure shared across the framework.

from dataclasses import dataclass, asdict
from datetime import datetime, timezone, timedelta


def _now_iso() -> str:
    "Return the current GMT+8 time as an ISO-8601 string."
    return datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%dT%H:%M:%S+08:00")


@dataclass
class Fingerprint:
    """A single vulnerability fingerprint, matching the Stage 1 schema."""

    id: str
    target: str
    endpoint: str
    method: str
    vulnerability_class: str
    severity: str
    payload: str
    detection_type: str
    detection_value: str
    status: str = "open"
    source_scanner: str = "manual"
    created_at: str = ""
    last_verified_at: str = ""

    def __post_init__(self):
        # Stamp timestamps if the caller did not supply them.
        if not self.created_at:
            self.created_at = _now_iso()
        if not self.last_verified_at:
            self.last_verified_at = self.created_at

    def to_dict(self) -> dict:
        return asdict(self)