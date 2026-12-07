"""Efficiency Benchmark for Member 3 Audit Log Verification & SIEM Export.

Generates valid SHA-256 + HMAC-SHA256 + `.head` chained audit logs of 1,000, 10,000,
and 50,000 records and measures `verify_log()`, OCSF export, and ECS export separately
across 5 runs per size.

Usage:
    .venv/Scripts/python.exe tests/member3/benchmark_audit_siem.py
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path

# Ensure repo root is on sys.path when invoked as a script
REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mybroker.member3_audit import GENESIS_HASH
from mybroker.member3_audit.siem_export import export_siem_events
from mybroker.member3_audit.verifier import verify_log

SIZES = (1_000, 10_000, 50_000)
RUNS = 5
HMAC_KEY = "benchmark-audit-siem-key"


def generate_audit_log(log_path: Path, count: int, key: bytes) -> None:
    """Create a valid `count`-record hash-chained + HMAC-signed audit log with `.head` anchor."""
    prev = GENESIS_HASH
    lines: list[str] = []
    for seq in range(count):
        is_block = (seq % 10) == 0
        body = {
            "seq": seq,
            "ts": "2026-12-07T02:10:00+00:00",
            "run_id": f"bench-run-{seq % 50}",
            "agent": "hr" if is_block else "finance",
            "tool": "send_email" if is_block else "list_invoices",
            "decision": "BLOCK" if is_block else "ALLOW",
            "reason": f"benchmark record {seq}",
            "short_reason": f"benchmark record {seq}",
            "args": {"i": seq},
            "resource": "egress.email" if is_block else "finance.invoices",
            "action": "egress" if is_block else "read",
            "classification": "Public" if is_block else "Internal",
            "signals": ["DLP policy match"] if is_block else [],
            "policy_ids": ["dlp.block"] if is_block else ["finance.ok"],
            "mitre_owasp_tags": ["LLM02 Sensitive Information Disclosure"] if is_block else [],
            "trust_score": 65.0 if is_block else 92.0,
            "risk_score": 90 if is_block else 5,
            "remediation": "Block external egress." if is_block else "",
            "approved": None,
            "executed": not is_block,
            "is_error": False,
            "output_modified": False,
            "prev_hash": prev,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
        entry_hash = hashlib.sha256((prev + canonical).encode()).hexdigest()
        sig = hmac.new(key, entry_hash.encode(), hashlib.sha256).hexdigest()
        lines.append(json.dumps({**body, "hash": entry_hash, "hmac_sig": sig}, separators=(",", ":")))
        prev = entry_hash

    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    head_sig = hmac.new(key, f"{count - 1}:{prev}".encode(), hashlib.sha256).hexdigest()
    Path(f"{log_path}.head").write_text(
        json.dumps({"seq": count - 1, "head_hash": prev, "head_sig": head_sig}) + "\n",
        encoding="utf-8",
    )


def run_benchmark() -> dict[int, dict[str, dict[str, float]]]:
    os.environ["SENTINEL_AUDIT_HMAC_KEY"] = HMAC_KEY
    key_bytes = HMAC_KEY.encode()
    results: dict[int, dict[str, dict[str, float]]] = {}

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        for size in SIZES:
            log_path = tmp_dir / f"audit_{size}.jsonl"
            t_gen0 = time.perf_counter()
            generate_audit_log(log_path, size, key_bytes)
            gen_s = time.perf_counter() - t_gen0
            file_mb = log_path.stat().st_size / (1024 * 1024)
            print(f"\n[Size {size:,} records | {file_mb:.2f} MB | generated in {gen_s:.3f}s]")

            verify_times: list[float] = []
            ocsf_times: list[float] = []
            ecs_times: list[float] = []

            for run_idx in range(1, RUNS + 1):
                # 1. Audit verification only
                t0 = time.perf_counter()
                ok, msg = verify_log(log_path)
                dt_verify = time.perf_counter() - t0
                assert ok is True, f"Verification failed at size={size} run={run_idx}: {msg}"
                verify_times.append(dt_verify)

                # 2. SIEM Export — OCSF (note: export_siem_events calls verify_log + load + OCSF conversion)
                t0 = time.perf_counter()
                ocsf_events = export_siem_events(log_path, fmt="ocsf")
                dt_ocsf = time.perf_counter() - t0
                assert len(ocsf_events) == size
                assert ocsf_events[0]["class_uid"] == 6003
                assert ocsf_events[0]["vajra"]["integrity_verified"] is True
                assert ocsf_events[-1]["vajra"]["integrity_verified"] is True
                ocsf_times.append(dt_ocsf)

                # 3. SIEM Export — ECS (note: export_siem_events calls verify_log + load + ECS conversion)
                t0 = time.perf_counter()
                ecs_events = export_siem_events(log_path, fmt="ecs")
                dt_ecs = time.perf_counter() - t0
                assert len(ecs_events) == size
                assert ecs_events[0]["ecs"]["version"] == "8.11.0"
                assert ecs_events[0]["vajra"]["integrity_verified"] is True
                assert ecs_events[-1]["vajra"]["integrity_verified"] is True
                ecs_times.append(dt_ecs)

                print(
                    f"  Run {run_idx}/{RUNS}: verify={dt_verify:.4f}s | "
                    f"ocsf_export={dt_ocsf:.4f}s | ecs_export={dt_ecs:.4f}s"
                )

            results[size] = {
                "verify": {
                    "median": statistics.median(verify_times),
                    "max": max(verify_times),
                    "us_per_rec": (statistics.median(verify_times) / size) * 1e6,
                },
                "ocsf_export": {
                    "median": statistics.median(ocsf_times),
                    "max": max(ocsf_times),
                    "us_per_rec": (statistics.median(ocsf_times) / size) * 1e6,
                },
                "ecs_export": {
                    "median": statistics.median(ecs_times),
                    "max": max(ecs_times),
                    "us_per_rec": (statistics.median(ecs_times) / size) * 1e6,
                },
            }

    print("\n=== SUMMARY (Median / Slowest across 5 runs) ===")
    print(f"{'Records':>8} | {'Verify Med':>10} | {'Verify Max':>10} | {'OCSF Med':>10} | {'OCSF Max':>10} | {'ECS Med':>10} | {'ECS Max':>10}")
    print("-" * 86)
    for size in SIZES:
        r = results[size]
        print(
            f"{size:>8,} | {r['verify']['median']:>9.4f}s | {r['verify']['max']:>9.4f}s | "
            f"{r['ocsf_export']['median']:>9.4f}s | {r['ocsf_export']['max']:>9.4f}s | "
            f"{r['ecs_export']['median']:>9.4f}s | {r['ecs_export']['max']:>9.4f}s"
        )

    print("\n=== SCALING RATIOS (Median) ===")
    for op in ("verify", "ocsf_export", "ecs_export"):
        m1 = results[1_000][op]["median"]
        m10 = results[10_000][op]["median"]
        m50 = results[50_000][op]["median"]
        print(
            f"  {op:12s}: 10k/1k={m10 / m1:.2f}x (ideal 10.0x) | "
            f"50k/10k={m50 / m10:.2f}x (ideal 5.0x) | "
            f"50k/1k={m50 / m1:.2f}x (ideal 50.0x) | "
            f"us/rec: 1k={results[1_000][op]['us_per_rec']:.1f}, "
            f"10k={results[10_000][op]['us_per_rec']:.1f}, "
            f"50k={results[50_000][op]['us_per_rec']:.1f}"
        )

    return results


if __name__ == "__main__":
    run_benchmark()
