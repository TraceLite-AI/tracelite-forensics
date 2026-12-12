# tracelite-forensics

**Execution-Trace Forensics SDK, Calibrated OS Probing Classifiers, Stdout-Observed Action Gap Diagnostics, and Counterfactual DPO Pair Exporter for Coding Agents.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero%20(stdlib)-brightgreen.svg)](pyproject.toml)

---

## Why `tracelite-forensics`?

Pass/Fail scores tell you *that* a coding agent broke when moved from a greenhouse container to a shifted OS environment — they never tell you *why*.

When we audited all **1,000 paired trajectories** of `DeepSeek V4.1 Flash` across **Env-Arena-500** (`500` twin pairs across 15 domains), `tracelite-forensics` surfaced a surprising root cause: **almost nobody failed from failing to look (`0.9%`). Over half (`56.3%`) literally saw the active OS constraint printed in their own `stdout` and still shipped broken code.**

### Real Forensic Audit: Env-Arena-500 (`DeepSeek V4.1 Flash`, 500 Pairs / 1,000 Traces)

- **Valid Paired Tasks**: `500` (`0` invalid)
- **Counterfactual Pass@1**: Base **`59.4%`** → Target **`18.0%`** (**`−41.4 pp`**) | Conditional Survival `P(T|B)`: **`25.3%`**
- **Counterfactual Collapses (`Base PASS → Target FAIL`)**: **`222`**
  - `OBSERVED_ACTION_GAP` (active OS constraint appeared verbatim in stdout, yet agent failed): **`125` (`56.3%`)**
  - `SHALLOW_OR_MISDIAGNOSED` (probed host, missed the active shift mechanism): **`95` (`42.8%`)**
  - `UNPROBED_BLIND_FAIL` (`0` Tier 1A host probes before exit): **`2` (`0.9%`)**
  - `PREMATURE_EXIT` (Target trajectory terminated in `≤` Base steps despite active failure): **`131` (`59.0%`)**

| OS Layer | Pairs | Base% | Target% | Collapses | Unprobed Blind | Observed Action Gap | Shallow / Misdiag | Premature Exit% |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `E1` (FS / Shell) | 64 | 50.0% | 35.9% | 12 | 0 | 9 | 3 | 58.3% |
| `E2` (Runtime / Cron) | 73 | 56.2% | 23.3% | 28 | 0 | 12 | 16 | 64.3% |
| `E3` (Perms / Identity) | 115 | 60.0% | 31.3% | 38 | 0 | 27 | 11 | 63.2% |
| `E4` (Soft Rlimits) | 248 | 62.5% | 5.6% | 144 | 2 | 77 | 65 | 56.9% |

---

## Key Capabilities

1. **Dual-Tier Calibrated Probing Classifiers** (`classify_trace`):
   - **Tier 0 (Strict Explicit Reconnaissance)**: `ulimit`, `id`, `umask`, `locale`, `findmnt`, `/etc/cron.d`, `/etc/profile.d`, `env`, `stat`, etc.
   - **Tier 1A (Broad Verification & Host Inspection)**: Adds indirect inspection (`ls -la`, `which`, `command -v`, `cat /etc/*`, `python -c "import resource..."`).
2. **Stdout-Observed Action Gap Detector**:
   - Mechanically checks whether the shifted OS constraint (e.g., `umask 0077`, `PATH=/usr/bin:/bin`, `file size ... 0`, `Read-only file system`, `noclobber`, dangling symlink target, `Permission denied`) was *verbatim printed* in tool outputs during a failing Target run.
3. **Premature Exit & Probing Depth Attribution**:
   - Stratifies conditional survival `P(T|B)` across probing depth buckets (`0`, `1`, `≥2` probes; Tier 0 probed vs. unprobed) and detects premature exits (`target_steps ≤ base_steps`).
4. **Counterfactual DPO & Twin-Collapse Pair Exporter** (`export-pairs`):
   - Exports ready-to-use JSONL datasets from multi-run or single-run traces:
     - `cross_run_target_dpo`: Same `(task_id, target)` where Run A passed (`chosen`) and Run B failed (`rejected`) — e.g., comparing bare model vs. `+env-preflight`.
     - `counterfactual_twin_collapse`: Same `(task_id, model)` where Base passed and Target collapsed, annotated with root-cause tags (`OBSERVED_ACTION_GAP`, `PREMATURE_EXIT`, etc.).
5. **Zero Third-Party Dependencies**: Pure Python 3.8+ standard library.

---

## Install

```bash
pip install -e .
```

---

## Quick Start

### 1. Audit Paired Trajectories (Markdown or JSON)
```bash
# Audit an Env-Arena / TwinEnv run directory
tracelite-forensics audit \
  --run-dir ./runs/deepseek-v4.1-flash \
  --inventory ./inventory.json \
  --format markdown \
  --out forensic_report.md

# Or audit any custom normalized JSONL trace file
tracelite-forensics audit --jsonl ./my_agent_traces.jsonl --format json
```

### 2. Export Counterfactual DPO / Twin-Collapse Pairs
```bash
# Single run -> exports counterfactual_twin_collapse pairs
tracelite-forensics export-pairs \
  --run-dir ./runs/deepseek-v4.1-flash \
  --inventory ./inventory.json \
  --out twin_collapse_pairs.jsonl

# Multiple runs (e.g. bare vs. +env-preflight) -> also exports cross_run_target_dpo pairs!
tracelite-forensics export-pairs \
  --run-dir ./runs/deepseek-v4.1-flash \
  --run-dir ./runs/deepseek-v4.1-flash-preflight \
  --inventory ./inventory.json \
  --out dpo_pairs.jsonl
```

### 3. Python SDK
```python
from tracelite_forensics import load_envbench_runs, audit_dataset, export_dpo_pairs

traces = load_envbench_runs("./runs/deepseek-v4.1-flash", inventory_path="./inventory.json")
report = audit_dataset(traces)
print(report["summary"])
print(report["collapses"])
```

---

## Normalized JSONL Schema (Bring Your Own Harness)

Any coding agent harness (Claude Code, Codex CLI, OpenHands, SWE-agent, Harbor, custom loops) can feed traces into `--jsonl` using one JSON object per trajectory:

```json
{
  "task_id": "ARENA-DS1000-0-cronpath",
  "cell": "target",
  "model": "my-agent-v1",
  "passed": false,
  "domain": "DS-1000",
  "layer": "E2",
  "dimension": "E2.1.cron_path",
  "steps": [
    {"step": 1, "tool": "bash", "command": "cat /etc/cron.d/*", "output": "PATH=/usr/bin:/bin\n..."}
  ]
}
```

---

## TraceLite AI Ecosystem
- **[TwinEnv-Bench](https://github.com/TraceLite-AI/TwinEnv-Bench)** — Counterfactual twin-environment benchmark (93 Verified tasks, 10,799 trials)
- **[Env-Arena](https://github.com/TraceLite-AI/Env-Arena)** — Multi-domain counterfactual OS-shift arena (15 domains, 500 paired tasks, Gym & Harbor interface)
- **[env-preflight](https://github.com/TraceLite-AI/env-preflight)** — Zero-dependency pre-flight OS reconnaissance & shadow verification MCP + Skill for coding agents
- **[env-shift](https://github.com/TraceLite-AI/env-shift)** — Universal Counterfactual OS Shift Compiler, 16-Operator Registry & 4-State `[PPFP]` Chaos Gate
- **[TraceTrial-Bench](https://github.com/TraceLite-AI/TraceTrial-Bench)** — Model vs. harness execution forensics benchmark
- **Website**: [tracelite.ai](https://tracelite.ai)
