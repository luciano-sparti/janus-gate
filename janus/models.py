"""Core domain models for Janus Policy-as-Code evaluation."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Finding severity ordered from lowest to highest."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def from_str(cls, value: str) -> Severity:
        normalized = value.strip().upper()
        try:
            return cls[normalized]
        except KeyError as exc:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"Invalid severity '{value}'; expected one of: {valid}") from exc

    @property
    def label(self) -> str:
        return self.name.lower()

    @property
    def sarif_level(self) -> str:
        if self >= Severity.HIGH:
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"


@dataclass(frozen=True)
class Resource:
    """Normalized infrastructure or CI/CD resource extracted by a parser."""

    resource_type: str
    name: str
    file_path: str
    line: int
    attributes: dict[str, Any]


@dataclass(frozen=True)
class PolicyRule:
    """Declarative YAML security/compliance policy rule."""

    id: str
    title: str
    description: str
    severity: Severity
    pack: str
    resource_type: str
    frameworks: tuple[str, ...]
    remediation: str
    match: dict[str, Any]
    references: tuple[str, ...] = ()


@dataclass(frozen=True)
class Waiver:
    """Time-bounded, justified exception defined in .janus.yaml."""

    rule_id: str
    path: str = "*"
    reason: str = ""
    expires: str | None = None


@dataclass(frozen=True)
class Finding:
    """Single policy violation detected against a scanned resource."""

    rule_id: str
    title: str
    description: str
    severity: Severity
    pack: str
    frameworks: tuple[str, ...]
    file_path: str
    line: int
    resource_name: str
    remediation: str
    waived: bool = False
    waiver_reason: str | None = None
    references: tuple[str, ...] = ()


@dataclass
class ScanResult:
    """Aggregated result of a Janus policy scan."""

    target: str
    files_scanned: int = 0
    resources_evaluated: int = 0
    rules_loaded: int = 0
    findings: list[Finding] = field(default_factory=list)
    expired_waivers: list[Waiver] = field(default_factory=list)
    expiring_soon_waivers: list[Waiver] = field(default_factory=list)
    unused_waivers: list[Waiver] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)

    @property
    def active_findings(self) -> list[Finding]:
        return [f for f in self.findings if not f.waived]

    @property
    def waived_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.waived]

    def failing_findings(self, fail_on: Severity) -> list[Finding]:
        return [f for f in self.active_findings if f.severity >= fail_on]

    def passed(self, fail_on: Severity, fail_on_expired_waivers: bool = True) -> bool:
        if self.failing_findings(fail_on):
            return False
        return not (fail_on_expired_waivers and self.expired_waivers)
