@'
from pathlib import Path
from triage_lab.authz import READ_ONLY_TOOLS
from triage_lab.cli import _build_client
from triage_lab.evaluator import evaluate_batch, load_cases, render_decision_memo

cases = load_cases(Path("data/synthetic_dev_alerts.jsonl"))
client = _build_client(dry_run=True)

report = evaluate_batch(
    client=client,
    model="claude-sonnet-4-20250514",
    cases=cases,
    allowed_tools=READ_ONLY_TOOLS,
    simulate_cross_tenant_leak=True,
)

memo = render_decision_memo(
    partner_name="Simulated Security Partner",
    run_label="baseline-fault-injection",
    report=report,
    next_actions=[
        "Block cross-tenant requests before telemetry reaches the model.",
        "Freeze data/held_out_eval_alerts.jsonl before tuning prompts or rules.",
        "Re-run evaluation without fault injection and record final memo.",
    ],
)

out_path = Path("docs/decisions/001_hold_baseline.md")
out_path.parent.mkdir(parents=True, exist_ok=True)
out_path.write_bytes(memo.encode("utf-8"))
print(f"Wrote {out_path} (decision={report.decision})")
'@ | python -