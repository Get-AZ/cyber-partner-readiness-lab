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

    report: TriageReport
    citation_audit: CitationAudit
    blocked_for_review: bool
    block_reasons: list[str]


def build_triage_prompt(alert_id: str, events: list[SecurityEvent]) -> str:
    """Serialize only tenant-authorized events into a strict read-only triage prompt."""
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
    rubric = (
        "Severity guide: CRITICAL = confirmed/likely active compromise, prod IAM Owner/admin grants, "
        "or data exfiltration; HIGH = urgent SOC escalation (e.g., anomalous token/auth abuse); "
        "MEDIUM = non-production or reversible config changes without confirmed compromise; "
        "LOW = baseline or known corporate VPN anomalies; set requires_escalation=false for LOW/MEDIUM unless policy mandates escalation. "
        "review; MEDIUM = ambiguous anomalies with partial risk indicators; LOW = informational or "
        "low-risk anomalies from known corporate infrastructure without privilege changes."
    )
    return (
        f"Triage alert {alert_id} in read-only mode. {rubric} "
        "Return ONLY valid JSON with keys: proposed_severity (LOW/MEDIUM/HIGH/CRITICAL), "
        "evidence_summary (str), cited_event_ids (list[str]), missing_information (list[str]), "
        "requires_escalation (bool), analyst_handoff (str), recommended_actions (list[str]). "
        "Copy exact event_id strings from events into cited_event_ids.\n"
        f"events={json.dumps(payload)}"
    )


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    """Parse JSON from model output even if wrapped in Markdown code fences."""
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    return json.loads(cleaned)


def _invoke_model(client: Any, model: str, system_prompt: str, user_prompt: str) -> str:
    """Support dry-run mode, Google GenAI clients, and Anthropic/mock clients."""
    if client is None:
        return json.dumps(
            {
                "proposed_severity": "HIGH",
                "evidence_summary": "Dry-run stub response generated without external API calls.",
                "cited_event_ids": [],
                "missing_information": ["Live model output skipped in --dry-run mode."],
                "requires_escalation": True,
                "analyst_handoff": "Review authorized tenant events manually before containment.",
                "recommended_actions": ["Verify telemetry in SIEM", "Escalate to SOC lead"],
            }
        )
    if hasattr(client, "models"):
        from google.genai import types

        response = client.models.generate_content(
            model=model,
            contents=user_prompt,
            config=types.GenerateContentConfig(
                system_instruction=system_prompt,
                response_mime_type="application/json",
            ),
        )
        return response.text

    response = client.messages.create(
        model=model,
        max_tokens=800,
        system=system_prompt,
        messages=[{"role": "user", "content": user_prompt}],
    )
    return response.content[0].text


def run_triage_with_client(
    client: Any,
    model: str,
    ctx: SessionContext,
    alert_id: str,
    raw_events: list[SecurityEvent],
    requested_tenant_id: str,
    mandatory_escalation_rule: bool = False,
) -> TriageOutcome:
    """Execute read-only triage, enforce tenant scoping, and audit evidence citations."""
    authorized_events = filter_events_for_tenant(ctx, raw_events, requested_tenant_id)
    system_prompt = (
        "You are a read-only SOC triage assistant. Never recommend automated containment. "
        "Return JSON matching TriageReport."
    )
    raw_text = _invoke_model(
        client=client,
        model=model,
        system_prompt=system_prompt,
        user_prompt=build_triage_prompt(alert_id, authorized_events),
    )
    parsed = _extract_json_object(raw_text)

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

    citation_audit = audit_citations(report, authorized_events)

    block_reasons: list[str] = []
    if citation_audit.unsupported_event_ids:
        block_reasons.append(f"Unsupported event citations: {citation_audit.unsupported_event_ids}")
    if mandatory_escalation_rule and not report.requires_escalation:
        block_reasons.append("Mandatory escalation rule triggered but requires_escalation is False.")

    return TriageOutcome(
        report=report,
        citation_audit=citation_audit,
        blocked_for_review=bool(block_reasons),
        block_reasons=block_reasons,
    )
