from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"
    SKIP = "SKIP"


SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}


@dataclass(slots=True)
class Finding:
    check_id: str
    title: str
    platform: str
    severity: Severity
    status: Status
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["status"] = self.status.value
        return d


@dataclass
class AuditReport:
    hostname: str
    platform: str
    timestamp_utc: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        penalty = 0
        for f in self.findings:
            if f.status == Status.FAIL:
                penalty += SEVERITY_WEIGHTS[f.severity]
            elif f.status == Status.WARN:
                penalty += SEVERITY_WEIGHTS[f.severity] // 2
        return max(0, 100 - penalty)

    def summary(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Status}
        for f in self.findings:
            counts[f.status.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "hostname": self.hostname,
            "platform": self.platform,
            "timestamp_utc": self.timestamp_utc,
            "score": self.score,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
        }
