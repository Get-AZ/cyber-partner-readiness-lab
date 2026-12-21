"""Unit tests for CLI memo output flags (--no-write-memo and --output-memo)."""

from __future__ import annotations

import sys
from pathlib import Path

from triage_lab.cli import main


def test_no_write_memo_skips_file_creation(tmp_path: Path, monkeypatch, capsys) -> None:
    """Verify --no-write-memo prevents creating or modifying any decision memo on disk."""
    # Point --output-memo at a temp file to confirm it is never created when --no-write-memo is set.
    memo_target = tmp_path / "should_not_exist.md"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "triage_lab",
            "--dataset",
            "data/held_out_eval_alerts.jsonl",
            "--dry-run",
            "--no-write-memo",
            "--output-memo",
            str(memo_target),
            "--run-label",
            "test-no-write",
        ],
    )

    main()

    captured = capsys.readouterr()
    assert not memo_target.exists()
    assert "Memo write skipped (--no-write-memo)" in captured.out


def test_output_memo_writes_to_custom_path(tmp_path: Path, monkeypatch, capsys) -> None:
    """Verify --output-memo creates parent directories and writes the memo to a custom destination."""
    # Use a nested temp path to confirm parent directory creation works for custom memo targets.
    memo_target = tmp_path / "nested" / "custom_memo.md"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "triage_lab",
            "--dataset",
            "data/held_out_eval_alerts.jsonl",
            "--dry-run",
            "--output-memo",
            str(memo_target),
            "--run-label",
            "test-custom-out",
        ],
    )

    main()

    captured = capsys.readouterr()
    assert memo_target.exists()
    content = memo_target.read_text(encoding="utf-8")
    assert "# Readiness Decision Memo (test-custom-out)" in content
    assert f"Memo written to {memo_target}" in captured.out
