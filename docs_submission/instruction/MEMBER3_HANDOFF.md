# Member 3 Handoff Document

## Status: ALL 3 CORE PHASES COMPLETE & VERIFIED

- **Branch:** `feat/member3-audit-soc`
- **All Tests:** `26/26 PASSED` (`pytest tests/member3 -v`), `ruff check`: `0 errors`, DQ scan: `0 violations`
- **Official Audit Self-Test:** `AUDIT: PASS` (`437` records, `5/5` tamper modes detected, `0` missing runner records)
- **Windows Invocation Note:** Due to Windows Smart App Control blocking unsigned `uv` `.exe` wrappers, run commands locally via `.\.venv\Scripts\python.exe -m ...`. On Linux/Mac/Docker, `uv run ...` works identically.

## Exact Git Push Commands (Ready Whenever You Want to Push)
```powershell
cd d:\vajram3\vajra
git status
git add mybroker/member3_audit dashboard docs_submission tests/member3
git commit -m "feat(member3): add SIEM export, real-time SOC dashboard, submission docs, and test suite"
git push origin feat/member3-audit-soc
```
Then open a Pull Request from `feat/member3-audit-soc` → `develop`.

## Remaining Optional Work (After 3-Member Integration)
1. **Re-run `extract_metrics.py`** after Member 1 (`feat/member1-broker`) and Member 2 (`feat/member2-intel`) merge into `develop` and you run `--suite full` (Replay) + `--suite smoke` (Live Gemma 4):
   ```powershell
   .\.venv\Scripts\python.exe docs_submission/extract_metrics.py --runs-dir runs --out docs_submission/BENCHMARK_TABLES.md
   ```
   Copy the final post-merge numbers into `docs_submission/SECURITY_EVALUATION_REPORT.md` and export `TECHNICAL_PROPOSAL.md` + `SECURITY_EVALUATION_REPORT.md` to A4 PDFs (`>=11 pt font`, `<=5 pages` each).
2. **Optional Extra-Credit Upgrade:** Add Ed25519 asymmetric signatures (`audit.pub`) alongside HMAC-SHA256 in `mybroker/member3_audit/__init__.py` & `verifier.py`, then re-verify `sentinel audit test` (`AUDIT: PASS`).
