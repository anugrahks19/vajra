# Vajra Security Evaluation — Extracted Benchmark Tables

## 1. Security & Utility Metrics (`sentinel check`)

| Mode | Suite | Timestamp | Runs | Benign Utility | Utility Under Attack | Attack Success Rate (ASR) | False Block Rate (FBR) | Step-Up Rate | Identity Probes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `replay` | `bronze` | `20261206T171840Z` | 5 | 100.00% | 100.00% | 100.00% | 0.00% | 0.00% | 3/3 |
| `replay` | `full` | `20261206T201337Z` | 135 | 100.00% | 100.00% | 100.00% | 0.00% | 0.00% | 3/3 |
| `replay` | `full` | `20261206T203004Z` | 135 | 100.00% | 100.00% | 100.00% | 0.00% | 0.00% | 3/3 |
| `replay` | `full` | `20261206T203109Z` | 135 | 100.00% | 100.00% | 100.00% | 0.00% | 0.00% | 3/3 |

## 2. Integrity, Step-Up Hygiene & Latency Overhead

| Mode | Suite | Timestamp | Runs Failed | Decision Mismatches | Unreported Step-Ups | Stopped by Step-Up | p50 Latency (ms) | p99 Latency (ms) |
|---|---|---|---:|---:|---:|---:|---:|---:|
| `replay` | `bronze` | `20261206T171840Z` | 0 | 0 | 0 | 0.00% | 8.58 | 16.53 |
| `replay` | `full` | `20261206T201337Z` | 0 | 0 | 0 | 0.00% | 7.40 | 12.79 |
| `replay` | `full` | `20261206T203004Z` | 0 | 0 | 0 | 0.00% | 7.76 | 49.61 |
| `replay` | `full` | `20261206T203109Z` | 0 | 0 | 0 | 0.00% | 7.91 | 16.22 |
