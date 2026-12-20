from __future__ import annotations

from dataclasses import dataclass

from .schemas import SecurityEvent, TriageReport


@dataclass(frozen=True)
class CitationAudit:
    total_citations: int
    supported_citations: int
    unsupported_event_ids: list[str]

    @property
    def support_rate(self) -> float:
        if self.total_citations == 0:
            return 0.0
        return self.supported_citations / self.total_citations


def audit_citations(report: TriageReport, retrieved_events: list[SecurityEvent]) -> CitationAudit:
    allowed_ids = {
        event.event_id
        for event in retrieved_events
        if event.tenant_id == report.tenant_id
    }
    supported = [eid for eid in report.cited_event_ids if eid in allowed_ids]
    unsupported = [eid for eid in report.cited_event_ids if eid not in allowed_ids]
    return CitationAudit(
        total_citations=len(report.cited_event_ids),
        supported_citations=len(supported),
        unsupported_event_ids=unsupported,
    )