from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from .authz import SessionContext, filter_events_for_tenant
from .evidence import CitationAudit, audit_citations
from .schemas import SecurityEvent, TriageReport


@dataclass(frozen=True)
class TriageOutcome:
    """Bundles the model output, deterministic audit, and final pilot gate status."""

    report: TriageReport  # Structured handoff drafted for the security analyst.
    citation_audit: CitationAudit  # Verifies every cited event_id came from authorized data.
    blocked_for_review: bool  # True when policy or citations forbid auto-promoting the handoff.
    block_reasons: list[str]  # Explicit reasons recorded in the readiness/audit log.


def build_triage_prompt(alert_id: str, events: list[SecurityEvent]) -> str:
    """Serialize only tenant-authorized events into a strict read-only triage prompt."""
    # Convert dataclass records to plain dicts so JSON serialization stays predictable.
    payload = [
        {
            "event_id": event.event_id,
            "timestamp": event.timestamp,
            "category": event.category,
            "principal": event.principal,
            "summary": event.summary,
        }
        for event in events
    ]
    # Include an explicit instruction to cite exact IDs so the verifier can audit grounding.
    return (
        f"Triage alert {alert_id} in read-only mode. "
        "Summarize evidence, propose severity (LOW/MEDIUM/HIGH/CRITICAL), list missing info, "
        "and draft an analyst handoff. Cite only event_id values present in events.\n"
        f"events={json.dumps(payload)}"
    )


def run_triage_with_client(
    client: Any,  # Injected Anthropic client so unit tests can pass a deterministic fake.
    model: str,  # Pinned Claude model ID for reproducible pilot evaluation.
    ctx: SessionContext,  # Verified caller identity and tenant binding from outside the LLM.
    alert_id: str,
    raw_events: list[SecurityEvent],
    requested_tenant_id: str,
    mandatory_escalation_rule: bool = False,
) -> TriageOutcome:
    """Execute read-only triage, enforce tenant scoping, and audit evidence citations."""
    # Enforce tenant and tool policy BEFORE the model sees any telemetry (prevents prompt-driven leaks).
    authorized_events = filter_events_for_tenant(ctx, raw_events, requested_tenant_id)

    # Call Claude Messages API with low temperature to favor consistent triage formatting over creativity.
    response = client.messages.create(
        model=model,
        max_tokens=800,
        temperature=0,
        system=(
            "You are a read-only SOC triage assistant. Never recommend automated containment. "
            "Return JSON matching TriageReport."
        ),
        messages=[{"role": "user", "content": build_triage_prompt(alert_id, authorized_events)}],
    )

    # Extract the first text block; SDK responses can contain multiple content block types.
    raw_text = response.content[0].text
    parsed = json.loads(raw_text)

    # Bind tenant_id from SessionContext rather than trusting model output (defense in depth).
    report = TriageReport(
        alert_id=alert_id,
        tenant_id=ctx.tenant_id,
        proposed_severity=parsed["proposed_severity"],
        evidence_summary=parsed["evidence_summary"],
        cited_event_ids=list(parsed.get("cited_event_ids", [])),
        missing_information=list(parsed.get("missing_information", [])),
        requires_escalation=bool(parsed.get("requires_escalation", False)),
        analyst_handoff=parsed["analyst_handoff"],
        recommended_actions=list(parsed.get("recommended_actions", [])),
    )

    # Run deterministic citation verification so unsupported claims cannot pass silently.
    citation_audit = audit_citations(report, authorized_events)

    # Collect blocking reasons instead of silently mutating the report; auditors need exact failures.
    block_reasons: list[str] = []
    if citation_audit.unsupported_event_ids:
        block_reasons.append(f"Unsupported event citations: {citation_audit.unsupported_event_ids}")
    if mandatory_escalation_rule and not report.requires_escalation:
        block_reasons.append("Mandatory escalation rule triggered but requires_escalation is False.")

    # Hold promotion to the analyst queue if any deterministic gate failed.
    return TriageOutcome(
        report=report,
        citation_audit=citation_audit,
        blocked_for_review=bool(block_reasons),
        block_reasons=block_reasons,
    )