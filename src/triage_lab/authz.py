from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .schemas import SecurityEvent


class AuthorizationError(PermissionError):
    """Raised when a tool call violates tenant scope or read-only policy."""


@dataclass(frozen=True)
class SessionContext:
    actor_id: str
    tenant_id: str
    role: str
    allowed_tools: frozenset[str]


READ_ONLY_TOOLS = frozenset({"fetch_alert_events", "lookup_principal_context"})


def authorize_tool_call(ctx: SessionContext, tool_name: str, requested_tenant_id: str) -> None:
    if tool_name not in READ_ONLY_TOOLS:
        raise AuthorizationError(f"Tool '{tool_name}' is blocked: pilot is strictly read-only.")
    if tool_name not in ctx.allowed_tools:
        raise AuthorizationError(f"Role '{ctx.role}' lacks permission for '{tool_name}'.")
    if requested_tenant_id != ctx.tenant_id:
        raise AuthorizationError(
            f"Cross-tenant access denied: session={ctx.tenant_id}, requested={requested_tenant_id}."
        )


def filter_events_for_tenant(
    ctx: SessionContext,
    events: Iterable[SecurityEvent],
    requested_tenant_id: str,
) -> list[SecurityEvent]:
    authorize_tool_call(ctx, "fetch_alert_events", requested_tenant_id)
    return [event for event in events if event.tenant_id == ctx.tenant_id]