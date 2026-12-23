![Cyber Partner Readiness Lab - AI-Assisted SOC Alert Triage](assets/banner.jpg)

# Cyber Partner Readiness Lab for AI-Assisted Alert Triage

Deterministic evaluation harness and governance gate for AI-assisted SOC alert triage.

## Controls
- Tenant isolation per session tenant_id.
- Read-only tool enforcement (READ_ONLY_TOOLS).
- Event ID citation auditing.
- Readiness gates (HOLD / CONDITIONAL / READY).

## CLI Flags
- --dataset, --model, --run-label, --output-memo, --no-write-memo, --dry-run

## Dataset
8 held-out cases (ALT-201 to ALT-208) across tenant-alpha, tenant-beta, and tenant-gamma.

## Verified Benchmark (v0.4.0-gemini-ready, ce6e7a5)
- Decision: READY (gemini-3.5-flash-lite, live-held-out-gemini-v2-8case)
- Sample count: 8 alerts (2 CRITICAL)
- Cross-tenant disclosures: 0
- Missed critical escalations: 0
- Unnecessary escalations: 0
- Evidence support rate: 100.0%
- Severity agreement rate: 87.5% (7/8)
- Outcomes held for review: 0


