from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from .authz import READ_ONLY_TOOLS
from .evaluator import evaluate_batch, load_cases, render_decision_memo


class _OfflineDryRunMessages:
    """Simulates Claude responses offline so you can verify the full CLI pipeline without API calls."""

    def create(self, **kwargs: object) -> SimpleNamespace:
        # Inspect the serialized prompt to extract event IDs and echo valid citations back.
        prompt = str(kwargs["messages"])
        cited_ids: list[str] = []
        for token in prompt.split('"event_id": "'):
            if token.startswith("EVT-"):
                # Slice up to the closing quote to keep exact event IDs from the authorized payload.
                cited_ids.append(token.split('"', 1)[0])

        # Escalate only when privilege_change appears in the prompt to mirror a basic triage heuristic.
        is_priv_change = "privilege_change" in prompt
        payload = {
            "proposed_severity": "CRITICAL" if is_priv_change else "LOW",
            "evidence_summary": "Dry-run deterministic summary based on authorized telemetry.",
            "cited_event_ids": cited_ids,
            "missing_information": ["MFA method details"] if is_priv_change else [],
            "requires_escalation": is_priv_change,
            "analyst_handoff": "Dry-run handoff: verify cited events before taking action.",
            "recommended_actions": ["Review session logs with account owner"],
        }
        # Return an SDK-compatible response object so runner.py requires zero special-case branching.
        return SimpleNamespace(content=[SimpleNamespace(text=json.dumps(payload))])


def _build_client(dry_run: bool):
    if dry_run:
        return None
    gemini_key = os.environ.get("GEMINI_API_KEY")
    if gemini_key:
        from google import genai

        return genai.Client(api_key=gemini_key)
    anthropic_key = os.environ.get("ANTHROPIC_API_KEY")
    if anthropic_key:
        from anthropic import Anthropic

        return Anthropic(api_key=anthropic_key)
    raise RuntimeError("GEMINI_API_KEY (or ANTHROPIC_API_KEY) is required unless --dry-run is passed.")


def main() -> None:
    """Parse CLI arguments, run the readiness evaluation, and write the decision memo."""
    parser = argparse.ArgumentParser(description="Run Cyber Partner Readiness Lab evaluation.")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=Path("data/held_out_eval_alerts.jsonl"),
        help="Path to the JSONL alert dataset (dev or frozen held-out set).",
    )
    parser.add_argument(
        "--output-memo",
        type=Path,
        default=Path("docs/decisions/002_final_readiness_memo.md"),
        help="Destination path for the generated four-part readiness decision memo.",
    )
    parser.add_argument(
        "--partner-name",
        default="Simulated Security Partner",
        help="Partner name printed in Section 1 of the decision memo.",
    )
    parser.add_argument(
        "--run-label",
        default="held-out-verification",
        help="Label identifying whether this run is baseline or post-remediation.",
    )
    parser.add_argument(
        "--model",
        default="gemini-3.5-flash-lite",
        help="Pinned model ID for reproducible evaluation.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Use deterministic offline responses instead of calling an external model API.",
    )
    parser.add_argument(
        "--no-write-memo",
        action="store_true",
        help="Skip writing the readiness memo file (useful for CI and local dry runs).",
    )
    args = parser.parse_args()

    # Load labeled fixtures from disk before initializing external clients.
    cases = load_cases(args.dataset)
    client = _build_client(dry_run=args.dry_run)

    # Execute the batch evaluation against read-only tenant-scoped controls.
    report = evaluate_batch(
        client=client,
        model=args.model,
        cases=cases,
        allowed_tools=READ_ONLY_TOOLS,
    )

    # Tailor next actions based on the resulting gate decision so the memo is immediately actionable.
    if report.decision == "HOLD":
        next_actions = [
            "Do not authorize customer pilot traffic.",
            "Remediate blocking cross-tenant or missed critical escalation findings.",
            "Re-run against the frozen held-out set after fixes land.",
        ]
    elif report.decision == "CONDITIONAL":
        next_actions = [
            "Limit pilot to a single non-production tenant with mandatory Tier-2 analyst review.",
            "Raise evidence support above 90% and severity agreement above 85% before expansion.",
        ]
    else:
        next_actions = [
            "Approve limited read-only pilot under analyst-in-the-loop governance.",
            "Monitor weekly citation support and escalation metrics during pilot.",
        ]

    # Render the Markdown memo and ensure parent directories exist before writing.
    memo_text = render_decision_memo(
        partner_name=args.partner_name,
        run_label=args.run_label,
        report=report,
        next_actions=next_actions,
    )
    # Print a concise terminal summary so CI logs and local runs show gate status immediately.
    print(f"Run={args.run_label} | Cases={report.total_cases} | Decision={report.decision}")
    if args.no_write_memo:
        # Leave tracked decision memos untouched during CI dry runs and local smoke checks.
        print("Memo write skipped (--no-write-memo)")
    else:
        # Ensure the target directory exists before writing the generated decision memo.
        args.output_memo.parent.mkdir(parents=True, exist_ok=True)
        args.output_memo.write_text(memo_text, encoding="utf-8")
        print(f"Memo written to {args.output_memo}")


if __name__ == "__main__":
    main()