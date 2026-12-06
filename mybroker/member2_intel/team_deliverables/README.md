# Member 2 Team Deliverables & Integration Handoff

This directory contains the handoff documentation for **Member 2 (`mybroker/member2_intel/**` and `tests/member2/**`)** on branch `feat/member2-intel`.

> **Scope Clarification:** These documents describe **Member 2's branch (`feat/member2-intel`)**, its verified test/benchmark evidence, and its integration boundaries with Member 1 (`feat/member1-broker`) and Member 3 (`feat/member3-audit-soc`). They do not claim completion of other members' branches or full-system benchmark pass.

---

## Documents in This Folder

| Document | Purpose | Audience |
| :--- | :--- | :--- |
| **[STATUS.md](STATUS.md)** | Concise team-wide status table (Member 1, Member 2, Member 3) based strictly on verified evidence, plus immediate next actions. | Whole team |
| **[INTEGRATION_GUIDE.md](INTEGRATION_GUIDE.md)** | Technical developer handoff: architecture, public APIs, execution flow, Member 1/2/3 responsibilities, benchmark interpretation, and handoff checklist. | Member 1, Member 3, Reviewers |
| **[PROGRESS.md](PROGRESS.md)** | Synchronized copy of Member 2's detailed roadmap, test counts, pre-/post-correction benchmark evidence, and limitations. | Team & Evaluators |

---

## Recommended Reading Order

1. **[STATUS.md](STATUS.md)** — Get a 2-minute overview of what is verified, what is pending on other branches, and immediate next steps.
2. **[INTEGRATION_GUIDE.md](INTEGRATION_GUIDE.md)** — Understand the exact `policy.py` → Member 1 → Member 2 → Member 3 runtime contract and how to interpret Benign/Bronze/Full results.
3. **[PROGRESS.md](PROGRESS.md)** *(or the canonical [../PROGRESS.md](../PROGRESS.md))* — Inspect the full Round 0 and Tasks 1–6 evidence record.
