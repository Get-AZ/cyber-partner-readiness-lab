"""Regression tests for severity rubric framing and unnecessary-escalation accounting."""

from __future__ import annotations

from triage_lab.runner import build_triage_prompt
from triage_lab.schemas import SecurityEvent


def test_build_triage_prompt_includes_low_and_medium_boundaries() -> None:
    """Verify the prompt defines LOW and MEDIUM escalation boundaries alongside CRITICAL/HIGH."""
    event = SecurityEvent(
        event_id="EVT-9120",
        tenant_id="tenant-alpha",
        timestamp="2026-12-19T14:05:00Z",
        category="config_change",
        principal="ops-bot@alpha.internal",
        summary="Updated non-production log retention policy from 30 to 90 days",
    )
    prompt = build_triage_prompt("ALT-203", [event])
    assert "MEDIUM =" in prompt
    assert "LOW =" in prompt
    assert "requires_escalation=false" in prompt
