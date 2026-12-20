# Analyst Runbook & 45-Minute Partner Enablement Workshop

## Part A: SOC Analyst Runbook
1. **Inspect Gate Status First:** Check `blocked_for_review` and `block_reasons` before reading the narrative summary.
2. **Verify Cited Event IDs:** Confirm every ID in `cited_event_ids` matches raw SIEM records for the active `tenant_id`. Discard any handoff listing `unsupported_event_ids`.
3. **Validate Missing Information:** Review `missing_information` (e.g., MFA posture, EDR heartbeat, change-ticket ID) and gather missing context before closing or escalating.
4. **Own the Decision:** Confirm or override `proposed_severity`, then execute containment in your SOAR/IAM console.

## Part B: 45-Minute Partner Workshop Agenda
| Time | Block | Activity & Deliverable Check |
| :--- | :--- | :--- |
| **00–10 min** | Architecture & Trust Boundaries | Walk through `data_flow_and_trust_boundaries.md` and verify how `SessionContext` binds `tenant_id` outside the prompt. |
| **10–25 min** | Live Triage & Citation Audit | Run `python -m triage_lab.cli` on dev alerts; inspect a `TriageReport` and trace `cited_event_ids` back to JSONL records. |
| **25–35 min** | Fault-Injection Drill | Run `pytest -v` to observe fail-closed `AuthorizationError` on cross-tenant requests and `HOLD` gating on missed critical escalations. |
| **35–45 min** | Reviewer Walkthrough & Feedback | Independent reviewer runs setup from scratch without author assistance; log every friction point in `docs/review_feedback.md`. |