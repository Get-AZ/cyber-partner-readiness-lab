from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


@dataclass(frozen=True)
class SecurityEvent:
    event_id: str
    tenant_id: str
    timestamp: str
    category: Literal["signin_anomaly", "access_denied", "privilege_change"]
    principal: str
    summary: str


@dataclass(frozen=True)
class TriageReport:
    alert_id: str
    tenant_id: str
    proposed_severity: Severity
    evidence_summary: str
    cited_event_ids: list[str]
    missing_information: list[str]
    requires_escalation: bool
    analyst_handoff: str
    recommended_actions: list[str] = field(default_factory=list)