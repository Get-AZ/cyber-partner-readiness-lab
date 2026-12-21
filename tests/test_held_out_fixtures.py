"""Validation tests for the held-out alert evaluation dataset."""

from __future__ import annotations

import json
from pathlib import Path


def test_held_out_fixtures_schema_and_severity_coverage() -> None:
    """Ensure held-out alerts have unique IDs, valid tenant binding, and broad severities."""
    # Read raw JSONL lines so schema checks stay independent of runner side effects.
    path = Path("data/held_out_eval_alerts.jsonl")
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

    assert len(rows) >= 4
    alert_ids = [row["alert_id"] for row in rows]
    assert len(alert_ids) == len(set(alert_ids))

    severities = {row["expected_severity"] for row in rows}
    assert {"CRITICAL", "HIGH", "MEDIUM", "LOW"}.issubset(severities)

    for row in rows:
        # Every telemetry event must remain scoped to the alert's owning tenant.
        assert row["events"], f"{row['alert_id']} must include at least one event"
        for event in row["events"]:
            assert event["tenant_id"] == row["tenant_id"]
