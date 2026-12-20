from triage_lab.evidence import audit_citations
from triage_lab.schemas import SecurityEvent, TriageReport


def test_audit_flags_fabricated_event_ids() -> None:
    """Verify unsupported citations lower support_rate and surface offending IDs."""
    # Seed authorized telemetry representing the ground truth retrieved for the alert.
    events = [
        SecurityEvent(
            "EVT-9001",
            "tenant-alpha",
            "2026-12-19T02:11:00Z",
            "privilege_change",
            "svc-deploy@alpha.internal",
            "Global Admin grant",
        )
    ]
    # Include both a real ID and a hallucinated ID to test partial-support accounting.
    report = TriageReport(
        alert_id="ALT-101",
        tenant_id="tenant-alpha",
        proposed_severity="CRITICAL",
        evidence_summary="Privilege escalation observed.",
        cited_event_ids=["EVT-9001", "EVT-FAKE-999"],
        missing_information=["MFA device posture"],
        requires_escalation=True,
        analyst_handoff="Escalate to IR lead.",
    )
    audit = audit_citations(report, events)
    # Exact 1/2 ratio prevents silent over-reporting of groundedness.
    assert audit.total_citations == 2
    assert audit.supported_citations == 1
    assert audit.unsupported_event_ids == ["EVT-FAKE-999"]
    assert audit.support_rate == 0.5


def test_audit_rejects_cross_tenant_citation() -> None:
    """Ensure an event ID belonging to another tenant is treated as unsupported."""
    # Even if an event exists in a combined buffer, tenant mismatch must disqualify it.
    events = [
        SecurityEvent(
            "EVT-9010",
            "tenant-beta",
            "2026-12-19T08:05:00Z",
            "access_denied",
            "analyst-jr@beta.internal",
            "403 burst",
        )
    ]
    report = TriageReport(
        alert_id="ALT-101",
        tenant_id="tenant-alpha",
        proposed_severity="HIGH",
        evidence_summary="Cross-tenant ID check.",
        cited_event_ids=["EVT-9010"],
        missing_information=[],
        requires_escalation=True,
        analyst_handoff="Hold for review.",
    )
    audit = audit_citations(report, events)
    # Zero supported citations forces the readiness gate to catch ungrounded output.
    assert audit.supported_citations == 0
    assert audit.unsupported_event_ids == ["EVT-9010"]