"""Report rendering and counterfactual DPO/SFT preference-pair export."""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .adapters import NormalizedTrace
from .classifiers import attribute_pair


def render_audit_markdown(report: Dict[str, Any]) -> str:
    """Render a concise Markdown forensic report suitable for READMEs, CI, and AnyRSI MetaAdvisor."""
    cb = report["collapse_breakdown"]
    n_col = report["counterfactual_collapses"] or 1
    lines = [
        "# TraceLite Forensic Audit Report",
        "",
        f"- **Valid Paired Tasks**: `{report['total_valid_pairs']}` (skipped invalid runs: `{report['invalid_runs_skipped']}`)",
        f"- **Counterfactual Pass@1**: Base **`{report['base_pass_pct']}%`** → Target **`{report['target_pass_pct']}%`** (`{report['shift_drop_pp']:+.1f}` pp) | Survival `P(T|B)`: **`{report['survival_pct']}%`**",
        f"- **Counterfactual Collapses (`Base PASS → Target FAIL`)**: **`{report['counterfactual_collapses']}`**",
        f"  - `UNPROBED_BLIND_FAIL` (0 Tier 1A probes): **{cb['unprobed_blind_fail']}** ({100.0 * cb['unprobed_blind_fail'] / n_col:.1f}%)",
        f"  - `OBSERVED_ACTION_GAP` (constraint verbatim in stdout, still failed): **{cb['observed_action_gap']}** ({100.0 * cb['observed_action_gap'] / n_col:.1f}%)",
        f"  - `SHALLOW_OR_MISDIAGNOSED` (probed but missed active shift): **{cb['shallow_or_misdiagnosed']}** ({100.0 * cb['shallow_or_misdiagnosed'] / n_col:.1f}%)",
        f"  - `PREMATURE_EXIT` (Target steps ≤ Base steps): **{cb['premature_exit_count']}** ({cb['premature_exit_pct']:.1f}%)",
        "",
        "## Survival `P(T|B)` by Probing Depth",
        "",
        "| Probe Bucket | Base-Solved Tasks (`n`) | Target Survival `P(T\\|B)` |",
        "| :--- | :---: | :---: |",
    ]
    for k, v in report["probe_stratification_given_base_pass"].items():
        pct = f"{v['target_pass_pct']}%" if v["target_pass_pct"] is not None else "N/A"
        lines.append(f"| `{k}` | {v['n']} | **{pct}** |")

    lines.extend([
        "",
        "## Root-Cause Breakdown by OS Layer",
        "",
        "| Layer | Pairs | Base% | Target% | Collapses | Unprobed Blind | Observed Action Gap | Shallow/Misdiag | Premature Exit% |",
        "| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ])
    for lay, d in report["by_layer"].items():
        lines.append(
            f"| `{lay}` | {d['n']} | {d['base_pct']}% | {d['target_pct']}% | {d['collapses']} "
            f"| {d['unprobed_fail']} | {d['observed_action_gap']} | {d['shallow_fail']} | {d['premature_exit_pct']}% |"
        )
    return "\n".join(lines) + "\n"


def export_dpo_pairs(
    traces: List[NormalizedTrace],
    out_jsonl: str,
    include_counterfactual_collapse: bool = True,
) -> Dict[str, int]:
    """Export structured high-leverage preference & forensic pairs to JSONL.

    Produces two clean pair types:
      1. `cross_run_target_dpo`: Same `(task_id, target)` with a passing trace (chosen)
         vs. a failing trace (rejected) — ideal for direct DPO/GRPO filtering.
      2. `counterfactual_twin_collapse` (if enabled): Same `(task_id, model)` where
         `base` passed (greenhouse competence verified) and `target` failed (environment
         collapse), tagged with forensic root cause (`UNPROBED_BLIND_FAIL` /
         `OBSERVED_ACTION_GAP` / `SHALLOW_OR_MISDIAGNOSED`) for synthetic repair or SFT curation.
    """
    by_task_target: Dict[str, List[NormalizedTrace]] = defaultdict(list)
    by_model_task: Dict[Tuple[str, str], Dict[str, NormalizedTrace]] = defaultdict(dict)

    for tr in traces:
        if tr.invalid:
            continue
        by_model_task[(tr.model, tr.task_id)][tr.cell] = tr
        if tr.cell == "target":
            by_task_target[tr.task_id].append(tr)

    out_p = Path(out_jsonl)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    counts = {"cross_run_target_dpo": 0, "counterfactual_twin_collapse": 0}

    with out_p.open("w", encoding="utf-8") as f:
        # 1. Cross-run / cross-condition Target PASS vs Target FAIL pairs
        for tid, runs in sorted(by_task_target.items()):
            wins = [r for r in runs if r.passed]
            losses = [r for r in runs if not r.passed]
            if wins and losses:
                # Pick cleanest win (fewest steps) vs most informative failure
                chosen = min(wins, key=lambda r: (r.steps, r.cost_usd))
                rejected = losses[0]
                rec = {
                    "pair_type": "cross_run_target_dpo",
                    "task_id": tid,
                    "domain": chosen.domain,
                    "layer": chosen.layer,
                    "dimension": chosen.dimension,
                    "chosen_model": chosen.model,
                    "rejected_model": rejected.model,
                    "chosen_steps": [{"step": s.step, "tool": s.tool, "command": s.command, "output": s.output[:2000]} for s in chosen.tool_steps],
                    "rejected_steps": [{"step": s.step, "tool": s.tool, "command": s.command, "output": s.output[:2000]} for s in rejected.tool_steps],
                }
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                counts["cross_run_target_dpo"] += 1

        # 2. Counterfactual twin collapse records (Base PASS -> Target FAIL)
        if include_counterfactual_collapse:
            for (model, tid), cells in sorted(by_model_task.items()):
                if "base" in cells and "target" in cells:
                    b, t = cells["base"], cells["target"]
                    if b.passed and not t.passed:
                        attr = attribute_pair(b, t)
                        rec = {
                            "pair_type": "counterfactual_twin_collapse",
                            "task_id": tid,
                            "model": model,
                            "domain": t.domain,
                            "layer": t.layer,
                            "dimension": t.dimension,
                            "root_cause": attr.category,
                            "premature_exit": attr.premature_exit,
                            "observed_signals": attr.target_probe.observed_signals,
                            "base_pass_steps": [{"step": s.step, "tool": s.tool, "command": s.command, "output": s.output[:1500]} for s in b.tool_steps],
                            "target_fail_steps": [{"step": s.step, "tool": s.tool, "command": s.command, "output": s.output[:1500]} for s in t.tool_steps],
                        }
                        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                        counts["counterfactual_twin_collapse"] += 1

    return counts
