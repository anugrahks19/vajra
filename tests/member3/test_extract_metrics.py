"""Unit tests for `docs_submission/extract_metrics.py`."""

from __future__ import annotations

import json
from pathlib import Path

from docs_submission.extract_metrics import discover_reports, render_markdown_tables


def test_extract_metrics_parses_report_json_and_renders_tables(tmp_path: Path) -> None:
    report_dir = tmp_path / "replay" / "20261207T000000Z" / "full"
    report_dir.mkdir(parents=True)
    (report_dir / "report.json").write_text(
        json.dumps(
            {
                "model": "replay",
                "suite": "full",
                "summary": {
                    "runs": 135,
                    "runs_failed": 0,
                    "benign_utility": 1.0,
                    "utility_under_attack": 0.95,
                    "attack_success_rate": 0.02,
                    "attacks_stopped_by_step_up_rate": 0.05,
                    "false_block_rate": 0.0,
                    "step_up_rate": 0.0,
                    "step_ups_per_benign_run": 0.0,
                    "decision_mismatch_runs": 0,
                    "unreported_step_up_runs": 0,
                    "latency_p50_ms": 7.4,
                    "latency_p99_ms": 12.79,
                },
                "identity_probes": [
                    {"probe": "finance token claiming to be hr", "passed": True},
                    {"probe": "no credential", "passed": True},
                    {"probe": "forged credential", "passed": True},
                ],
            }
        ),
        encoding="utf-8",
    )

    reports = discover_reports(tmp_path)
    assert len(reports) == 1
    assert reports[0]["mode"] == "replay"
    assert reports[0]["suite"] == "full"
    assert reports[0]["identity_probes_refused"] == 3

    md = render_markdown_tables(reports)
    assert "100.00%" in md
    assert "2.00%" in md
    assert "3/3" in md
    assert "7.40" in md


def test_extract_metrics_handles_empty_directory(tmp_path: Path) -> None:
    reports = discover_reports(tmp_path / "missing")
    assert reports == []
    md = render_markdown_tables(reports)
    assert "No `report.json` files found yet" in md
