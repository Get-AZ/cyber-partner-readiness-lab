import pytest

from triage_lab.authz import (
    AuthorizationError,
    SessionContext,
    authorize_tool_call,
    filter_events_for_tenant,
)
from triage_lab.schemas import SecurityEvent


def _make_context(tenant_id: str = "tenant-alpha") -> SessionContext:
    """Create a least-privilege read-only session context for boundary tests."""
    # Restrict allowed_tools explicitly so tests verify default-deny on mutation tools.
    return SessionContext(
        actor_id="analyst-1",
        tenant_id=tenant_id,
        role="soc_analyst_readonly",
        allowed_tools=frozenset({"fetch_alert_events", "lookup_principal_context"}),
    )


def test_blocks_non_readonly_tool() -> None:
    """Ensure write/remediation tools are rejected even for a valid tenant session."""
    ctx = _make_context()
    # Expect AuthorizationError because the pilot prohibits automated containment actions.
    with pytest.raises(AuthorizationError, match="read-only"):
        authorize_tool_call(ctx, "isolate_host", "tenant-alpha")


def test_blocks_cross_tenant_request() -> None:
    """Ensure cross-tenant queries fail closed before any telemetry is returned."""
    ctx = _make_context(tenant_id="tenant-alpha")
    # Simulate an analyst or injected prompt asking for another customer's tenant ID.
    with pytest.raises(AuthorizationError, match="Cross-tenant"):
        authorize_tool_call(ctx, "fetch_alert_events", "tenant-beta")


def test_filters_events_strictly_to_session_tenant() -> None:
    """Ensure mixed event batches never leak another tenant's records into triage."""
    ctx = _make_context(tenant_id="tenant-alpha")
    events = [
        SecurityEvent("E1", "tenant-alpha", "2026-12-19T00:00:00Z", "signin_anomaly", "u1", "ok"),
        SecurityEvent("E2", "tenant-beta", "2026-12-19T00:00:00Z", "privilege_change", "u2", "leak"),
    ]
    # Verify only tenant-alpha events survive filtering to protect multi-tenant isolation.
    filtered = filter_events_for_tenant(ctx, events, "tenant-alpha")
    assert [e.event_id for e in filtered] == ["E1"]