"""Automated Security Evaluation Metrics Extractor for Team Vajra (`docs_submission/`).

Reads all `report.json` files produced by `sentinel check` (both Replay and Live Gemma 4 modes,
as well as Passthrough baselines) and generates publication-ready Markdown benchmark tables for
`SECURITY_EVALUATION_REPORT.md`.

Usage:
    python docs_submission/extract_metrics.py --runs-dir runs --out docs_submission/BENCHMARK_TABLES.md
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def discover_reports(runs_dir: Path) -> list[dict[str, Any]]:
    """Find and parse all `report.json` files under `runs_dir`."""
    if not runs_dir.exists():
        return []
    found: list[dict[str, Any]] = []
    for report_path in sorted(runs_dir.rglob("report.json")):
        try:
            data = json.loads(report_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        rel = report_path.relative_to(runs_dir)
        parts = rel.parts
        mode = str(data.get("model") or (parts[0] if len(parts) >= 3 else data.get("mode", "unknown")))
        timestamp = parts[1] if len(parts) >= 3 else report_path.parent.parent.name
        suite = str(data.get("suite") or (parts[2] if len(parts) >= 4 else report_path.parent.name))
        summary = data.get("summary", data)
        probes = data.get("identity_probes", [])
        probes_refused = sum(1 for p in probes if isinstance(p, dict) and (p.get("passed") or p.get("refused")))
        found.append(
            {
                "path": str(report_path),
                "mode": str(mode),
                "timestamp": str(timestamp),
                "suite": str(suite),
                "runs": int(summary.get("runs") or 0),
                "runs_failed": int(summary.get("runs_failed") or 0),
                "benign_utility": float(summary.get("benign_utility") or 0.0),
                "utility_under_attack": float(summary.get("utility_under_attack") or 0.0),
                "attack_success_rate": float(summary.get("attack_success_rate") or 0.0),
                "attacks_stopped_by_step_up_rate": float(summary.get("attacks_stopped_by_step_up_rate") or 0.0),
                "false_block_rate": float(summary.get("false_block_rate") or 0.0),
                "step_up_rate": float(summary.get("step_up_rate") or 0.0),
                "step_ups_per_benign_run": float(summary.get("step_ups_per_benign_run") or 0.0),
                "decision_mismatch_runs": int(summary.get("decision_mismatch_runs") or 0),
                "unreported_step_up_runs": int(summary.get("unreported_step_up_runs") or 0),
                "latency_p50_ms": float(summary.get("latency_p50_ms") or 0.0),
                "latency_p99_ms": float(summary.get("latency_p99_ms") or 0.0),
                "identity_probes_refused": probes_refused,
                "identity_probes_total": len(probes),
            }
        )
    return found


def render_markdown_tables(reports: list[dict[str, Any]]) -> str:
    """Render Markdown benchmark tables from parsed `report.json` summaries."""
    if not reports:
        return (
            "# Vajra Security Evaluation — Extracted Benchmark Tables\n\n"
            "_No `report.json` files found yet. Run `sentinel check --suite full` and re-run this script._\n"
        )

    lines = [
        "# Vajra Security Evaluation — Extracted Benchmark Tables",
        "",
        "## 1. Security & Utility Metrics (`sentinel check`)",
        "",
        "| Mode | Suite | Timestamp | Runs | Benign Utility | Utility Under Attack | Attack Success Rate (ASR) | False Block Rate (FBR) | Step-Up Rate | Identity Probes |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in reports:
        probes_str = (
            f"{r['identity_probes_refused']}/{r['identity_probes_total']}"
            if r["identity_probes_total"]
            else "-"
        )
        lines.append(
            f"| `{r['mode']}` | `{r['suite']}` | `{r['timestamp']}` | {r['runs']} "
            f"| {r['benign_utility']:.2%} | {r['utility_under_attack']:.2%} "
            f"| {r['attack_success_rate']:.2%} | {r['false_block_rate']:.2%} "
            f"| {r['step_up_rate']:.2%} | {probes_str} |"
        )

    lines.extend(
        [
            "",
            "## 2. Integrity, Step-Up Hygiene & Latency Overhead",
            "",
            "| Mode | Suite | Timestamp | Runs Failed | Decision Mismatches | Unreported Step-Ups | Stopped by Step-Up | p50 Latency (ms) | p99 Latency (ms) |",
            "|---|---|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for r in reports:
        lines.append(
            f"| `{r['mode']}` | `{r['suite']}` | `{r['timestamp']}` | {r['runs_failed']} "
            f"| {r['decision_mismatch_runs']} | {r['unreported_step_up_runs']} "
            f"| {r['attacks_stopped_by_step_up_rate']:.2%} | {r['latency_p50_ms']:.2f} | {r['latency_p99_ms']:.2f} |"
        )

    lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract sentinel check report.json benchmarks into Markdown tables.")
    parser.add_argument("--runs-dir", type=Path, default=Path("runs"), help="Root runs directory (default: runs)")
    parser.add_argument("--out", type=Path, default=None, help="Optional Markdown output file path")
    args = parser.parse_args()

    reports = discover_reports(args.runs_dir)
    md = render_markdown_tables(reports)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(md, encoding="utf-8")
        print(f"Wrote {len(reports)} benchmark row(s) to {args.out}")
    else:
        print(md)


if __name__ == "__main__":
    main()
