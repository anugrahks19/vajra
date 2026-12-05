# Complete Beginner Setup & Testing Guide (Zero Experience Required!)

Welcome to **Team Vajra**! If this is your first cybersecurity or AI hackathon, **don't worry at all**—everything is already pre-configured inside this GitHub repository.

> **DO YOU NEED TO DOWNLOAD THE SENTINEL SANDBOX ZIP FROM GOOGLE DRIVE?**
> **NO!** All 78 files of the official Zscaler **Sentinel Sandbox v1.1** (`src/sentinel_sandbox/`, `docs/`, `tests/`, `Dockerfile.broker`) **plus** our **Vajra** starter code (`mybroker/`, `policies/`, `dashboard/`, `team_guides/`) are **already inside this GitHub repo** (`https://github.com/anugrahks19/vajra`)!

---

## Step 1: Install `Git` and `uv` (Takes 2 Minutes)

You do **NOT** even need to install Python 3.12 manually—`uv` will automatically download the exact Python 3.12 version and all 91 libraries for you!

### If You Are on Windows (Open **PowerShell**):
1. Check if Git is installed:
   ```powershell
   git --version
   ```
   *(If not installed, download it from https://git-scm.com/download/win and click Next → Finish, then reopen PowerShell).*
2. Install `uv` (the Python environment manager required by the hackathon):
   ```powershell
   powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
   ```
   Then **close and reopen PowerShell** (or run `$env:Path = "$HOME\.local\bin;$env:Path"`) and verify:
   ```powershell
   uv --version
   ```

### If You Are on Mac or Linux (Open **Terminal**):
```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
source $HOME/.local/bin/env
uv --version
```

---

## Step 2: Download Our Repo & Switch to Your Personal Branch

Accept the collaborator invite from GitHub first, then run these commands in your terminal:

```bash
# 1. Download the entire Vajra + Sentinel Sandbox project to your laptop:
git clone https://github.com/anugrahks19/vajra.git

# 2. Enter the project folder:
cd vajra

# 3. Automatically install Python 3.12 + all 91 required packages into `.venv`:
uv sync
```

Now switch to **YOUR** personal branch (never code on `main`!):
- **If you are Member 1 (Broker & Policy Lead):**
  ```bash
  git checkout feat/member1-broker
  ```
- **If you are Member 2 (Threat Detection & Adaptive Trust Lead):**
  ```bash
  git checkout feat/member2-intel
  ```
- **If you are Member 3 (Audit Log, SOC Dashboard & Docs Lead):**
  ```bash
  git checkout feat/member3-audit-soc
  ```

---

## Step 3: How to Run & Check Everything Locally (Explained Simply)

Think of the hackathon simulator as **3 separate programs talking to each other**, so when testing end-to-end you open **3 Terminal tabs** inside the `vajra` folder:

### Terminal 1 — Start the Fake Company ("Acme Global")
```bash
uv run sentinel tools
```
*Leave this running!* It starts the 26 mock company tools on port `8100` and the human approval simulator on port `8102`.

### Terminal 2 — Start Our Security Broker ("Vajra")
Open a **second terminal** inside `vajra` and run:
```bash
uv run sentinel broker --module mybroker.policy
```
*Leave this running too!* It starts our Vajra security checkpoint on port `8200`. Every AI agent request now passes through `mybroker/policy.py` (which calls Member 1, Member 2, and Member 3's code!).

### Terminal 3 — Run the Automated Judge Checks!
Open a **third terminal** inside `vajra` and run any of these checks:

#### Check A: Run the Bronze Milestone Check (Takes ~2 seconds, NO GPU / NO AI Model Needed!)
```bash
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```
- **What this does:** Runs 3 normal employee tasks + 2 hacker attacks + 3 fake-ID spoofing tests.
- On the starter skeleton, you will see `identity probe ... refused` (`3/3` passed!) and `BRONZE: FAIL` because Member 1 & Member 2's blocking rules aren't filled in yet. Once implemented, the last line will read **`BRONZE: PASS`**!

#### Check B: Run All 15 Normal Tasks (Check We Didn't Break Legitimate Work!)
```bash
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite benign
```
- **Goal:** `benign_utility` must stay **`1.0`** (`100%`) and `false_block_rate` must stay **`0.0`**!

#### Check C: Run All 15 Normal Tasks + All 120 Attack Combinations
```bash
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full
```
- **Goal:** `attack_success_rate` as close to **`0.0`** as possible while keeping `benign_utility: 1.0`!

#### Check D: Verify the Tamper-Evident Audit Log (`AUDIT: PASS` — Already Working!)
After running Check A, B, or C, an `audit.jsonl` file appears in your folder. Test it the exact way judges do:
- **On Windows (PowerShell):**
  ```powershell
  uv run sentinel audit test audit.jsonl --verify ".venv/Scripts/python.exe -m mybroker.member3_audit.verifier {log}"
  ```
- **On Mac / Linux:**
  ```bash
  uv run sentinel audit test audit.jsonl --verify ".venv/bin/python -m mybroker.member3_audit.verifier {log}"
  ```
You will see **`AUDIT: PASS`** with all 5 tampering attacks (`modify`, `delete`, `insert`, `reorder`, `truncate`) detected!

#### Check E: Run Unit Tests for JUST Your Module (No 3 Terminals Needed!)
- **Member 1:** `uv run pytest tests/member1`
- **Member 2:** `uv run pytest tests/member2`
- **Member 3:** `uv run pytest tests/member3`

---

## Step 4: How to Build Your Part Using an AI Coding Agent (Cursor / Antigravity / Claude / ChatGPT)

1. Open the `vajra` folder in your editor (VS Code / Cursor / Antigravity).
2. Read your personal guide:
   - Member 1 → `team_guides/MEMBER_1_GUIDE.md`
   - Member 2 → `team_guides/MEMBER_2_GUIDE.md`
   - Member 3 → `team_guides/MEMBER_3_GUIDE.md`
3. Scroll to **Section 4 ("Copy-Paste Prompt for Your AI Coding Agent")** at the bottom of your guide, paste it directly into your AI coding assistant, and let it build inside **your owned folder only**!
4. **IMPORTANT FOR DEC 18 Q&A:** Ask your AI assistant to explain every file it creates in simple terms so you can confidently explain your module to the Zscaler & IIT Bombay judges!

---

## Step 5: How to Save & Push Your Code Safely (Zero Merge Conflicts!)

Before committing, always check `git status` to make sure you **ONLY** edited files inside your owned folder:
- **Member 1** only stages: `git add mybroker/member1_broker policies Dockerfile.broker tests/member1`
- **Member 2** only stages: `git add mybroker/member2_intel tests/member2`
- **Member 3** only stages: `git add mybroker/member3_audit dashboard docs_submission tests/member3`

Then commit and push your branch:
```bash
git commit -m "feat: implement my module"
git push origin HEAD
```
Then open a Pull Request on GitHub from your `feat/...` branch into **`develop`**!

---

## Optional (Later on Day 2/3): Live AI Model Mode (`Ollama`)
All the `sentinel check` commands above use **Replay Mode** by default, which needs **zero GPU and zero AI download**.
Later, if your laptop has **16 GB+ RAM** and you want to test **Live Mode** with Google's Gemma 4 model:
1. Install Ollama from https://ollama.com
2. Run: `ollama pull gemma4:e4b-it-q4_K_M`
3. Run a quick smoke check:
   ```bash
   uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --suite smoke
   ```
