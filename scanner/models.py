from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(slots=True)
class FormField:
    name: str
    value: str = ""
    field_type: str = "text"
    required: bool = False


@dataclass(slots=True)
class FormTarget:
    action: str
    method: str = "get"
    fields: list[FormField] = field(default_factory=list)


@dataclass(slots=True)
class PageTarget:
    requested_url: str
    final_url: str
    status_code: int
    content_type: str
    headers: dict[str, str]
    set_cookie_headers: list[str] = field(default_factory=list)
    body_length: int = 0
    body: str = ""
    links: list[str] = field(default_factory=list)
    forms: list[FormTarget] = field(default_factory=list)
    error: str | None = None


@dataclass(slots=True)
class Finding:
    category: str
    severity: str
    title: str
    url: str
    detail: str
    evidence: str = ""
    remediation: str = ""
    parameter: str = ""
    method: str = ""


@dataclass(slots=True)
class ScanReport:
    target: str
    started_at: datetime
    finished_at: datetime
    pages: list[PageTarget]
    findings: list[Finding]
    notes: list[str] = field(default_factory=list)

    @property
    def duration_seconds(self) -> float:
        return max(0.0, (self.finished_at - self.started_at).total_seconds())
