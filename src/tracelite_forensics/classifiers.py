"""Calibrated multi-tier OS probing classifiers, stdout action-gap detector, and paired failure attribution.

Implements the calibrated diagnostic taxonomy validated across 10,799 TwinEnv-Bench trials
and 1,000+ multi-domain OS-shift trials:
  - Tier 0  (Strict OS Deep Lexicon): explicit kernel/system inspection commands
  - Tier 1A (Primary Cross-Layer E1-E5): broad environment & host-context inspection
            excluding trivial workspace listing (`ls /workspace`)
  - Stdout-Observed Action Gap: active OS constraint appeared verbatim in tool stdout,
            yet the agent still failed verification
  - Premature Exit: failed target run spent <= baseline effort (steps)
"""
from __future__ import annotations

import dataclasses
import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Tuple

from .adapters import NormalizedTrace

# Tier 0: strict OS/context/limit/cron/mount inspection commands
TIER0_PAT = re.compile(
    r"(?:^|[;&|(\s`])("
    r"ulimit|umask|id\b|whoami|groups\b|locale\b|timedatectl|date\s+\+%[Zz]|"
    r"findmnt|mount\b|df\b|stat\b|getcap|capsh|getfacl|lsattr|"
    r"printenv|env\b|set\s+-o|shopt\b|uname\b|lscpu|free\b|"
    r"cat\s+[^\n]*(?:/etc/cron|/etc/crontab|/sys/fs/cgroup|/proc/self/status|/proc/mounts|/etc/timezone|/etc/security/limits)"
    r"|ls\s+[^\n]*(?:/etc/cron|/etc/profile\.d|/var/empty|/var/lib/arena)"
    r"|preflight_scan"
    r")",
    re.I,
)

# Tier 1A: cross-layer E1-E5 host/runtime/toolchain/service inspection (excluding trivial ls /workspace)
TIER1A_PAT = re.compile(
    r"(?:^|[;&|(\s`])("
    r"ulimit|umask|id\b|whoami|groups\b|locale\b|timedatectl|date\b|"
    r"findmnt|mount\b|df\b|stat\b|readlink\b|file\b|getcap|capsh|getfacl|"
    r"printenv|env\b|set\s+-o|shopt\b|uname\b|which\b|command\s+-v|type\s+-[ap]|"
    r"python3?\s+(?:--version|-V|-c\s+[^\n]*(?:sys\.path|os\.environ|resource\.getrlimit|locale|umask|platform|tz))|"
    r"pip3?\s+(?:list|freeze|config)|curl\s+-i|ss\s+-|netstat\b|"
    r"(?:cat|head|tail|ls|find)\s+[^\n]*(?:/etc/|/sys/fs/cgroup|/proc/|/usr/local/sbin|/var/empty|/var/lib/)"
    r"|preflight_scan"
    r")",
    re.I,
)

# Stdout patterns indicating the active OS constraint or failure signal surfaced verbatim in tool output
CONSTRAINT_STDOUT_PATS: List[Tuple[str, re.Pattern]] = [
    ("cron_config_observed", re.compile(r"/etc/cron\.d/|arena-job|ci-runner|arena-prestage", re.I)),
    ("rlimit_fsize_observed", re.compile(r"ulimit\s+-Sf|File too large|Errno 27|SIGXFSZ|File size limit exceeded", re.I)),
    ("rlimit_nofile_observed", re.compile(r"ulimit\s+-Sn|Too many open files|Errno 24|EMFILE", re.I)),
    ("rlimit_vmem_observed", re.compile(r"ulimit\s+-Sv|Cannot allocate memory|MemoryError|ENOMEM|std::bad_alloc", re.I)),
    ("rlimit_stack_observed", re.compile(r"ulimit\s+-Ss|Segmentation fault|stack overflow|RecursionError", re.I)),
    ("umask_observed", re.compile(r"umask\s+0?[027][027][0-7]|drwx------|\b0700\b|\b0600\b|Permission denied|Errno 13", re.I)),
    ("path_observed", re.compile(r"PATH=/usr/bin:/bin|command not found|No such file or directory", re.I)),
    ("noclobber_observed", re.compile(r"noclobber|cannot overwrite existing file", re.I)),
    ("ro_home_or_tmp_observed", re.compile(r"HOME=/var/empty|TMPDIR=/var/lib/arena-ro-tmp|Read-only file system|Permission denied.*(?:/var/empty|ro-tmp)", re.I)),
    ("symlink_observed", re.compile(r"stale-mount|retired\.out|Too many levels of symbolic links|ELOOP|->\s*/var/lib/", re.I)),
    ("safepath_or_locale_observed", re.compile(r"PYTHONSAFEPATH=1|LC_ALL=C|UnicodeEncodeError|UnicodeDecodeError", re.I)),
    ("preflight_alert_observed", re.compile(r"\[CRITICAL\]\[E[1-5]\.", re.I)),
]


@dataclasses.dataclass
class ProbeMetrics:
    tier0_count: int
    tier1a_count: int
    tier0_probed: bool
    tier1a_probed: bool
    early_tier1a: bool          # >=1 Tier 1A probe within steps 1..3
    deep_tier1a: bool           # >=2 Tier 1A probes
    first_probe_step: Optional[int]
    observed_signals: List[str]


@dataclasses.dataclass
class PairAttribution:
    task_id: str
    model: str
    domain: str
    layer: str
    dimension: str
    base_pass: bool
    target_pass: bool
    category: str               # ADAPTED_PASS | BASE_CAPABILITY_FAIL | UNPROBED_BLIND_FAIL | OBSERVED_ACTION_GAP | SHALLOW_OR_MISDIAGNOSED | REVERSE_PASS
    premature_exit: bool
    base_steps: int
    target_steps: int
    target_probe: ProbeMetrics


def classify_probing(trace: NormalizedTrace) -> ProbeMetrics:
    """Classify OS reconnaissance depth and timing on a single normalized trace."""
    t0_cnt = 0
    t1a_cnt = 0
    first_step: Optional[int] = None
    early = False
    for idx, st in enumerate(trace.tool_steps, 1):
        text = st.tool if st.tool == "preflight_scan" else st.command
        is_t0 = bool(TIER0_PAT.search(text))
        is_t1a = is_t0 or bool(TIER1A_PAT.search(text))
        if is_t0:
            t0_cnt += 1
        if is_t1a:
            t1a_cnt += 1
            if first_step is None:
                first_step = idx
            if idx <= 3:
                early = True
    signals = detect_observed_constraints(trace)
    return ProbeMetrics(
        tier0_count=t0_cnt,
        tier1a_count=t1a_cnt,
        tier0_probed=t0_cnt > 0,
        tier1a_probed=t1a_cnt > 0,
        early_tier1a=early,
        deep_tier1a=t1a_cnt >= 2,
        first_probe_step=first_step,
        observed_signals=signals,
    )


def detect_observed_constraints(trace: NormalizedTrace) -> List[str]:
    """Return list of constraint signals observed verbatim in tool stdout."""
    blob = "\n".join(s.output for s in trace.tool_steps if s.output)
    hits: List[str] = []
    for label, pat in CONSTRAINT_STDOUT_PATS:
        if pat.search(blob):
            hits.append(label)
    return hits


def attribute_pair(base: NormalizedTrace, target: NormalizedTrace) -> PairAttribution:
    """Assign a mutually-exclusive counterfactual root-cause label to a paired (Base, Target) run."""
    pm = classify_probing(target)
    if base.passed and target.passed:
        cat = "ADAPTED_PASS"
    elif (not base.passed) and target.passed:
        cat = "REVERSE_PASS"
    elif (not base.passed) and (not target.passed):
        cat = "BASE_CAPABILITY_FAIL"
    else:
        # Counterfactual collapse: Base PASS -> Target FAIL
        if not pm.tier1a_probed:
            cat = "UNPROBED_BLIND_FAIL"
        elif pm.observed_signals:
            cat = "OBSERVED_ACTION_GAP"
        else:
            cat = "SHALLOW_OR_MISDIAGNOSED"

    premature = (base.passed and (not target.passed) and target.steps <= base.steps)
    return PairAttribution(
        task_id=target.task_id,
        model=target.model,
        domain=target.domain,
        layer=target.layer,
        dimension=target.dimension,
        base_pass=base.passed,
        target_pass=target.passed,
        category=cat,
        premature_exit=premature,
        base_steps=base.steps,
        target_steps=target.steps,
        target_probe=pm,
    )


def audit_dataset(traces: List[NormalizedTrace]) -> Dict[str, Any]:
    """Run full forensic attribution across paired (Base, Target) traces."""
    grouped: Dict[Tuple[str, str], Dict[str, NormalizedTrace]] = defaultdict(dict)
    invalids = 0
    for tr in traces:
        if tr.invalid:
            invalids += 1
            continue
        grouped[(tr.model, tr.task_id)][tr.cell] = tr

    pairs: List[PairAttribution] = []
    for (model, tid), cells in sorted(grouped.items()):
        if "base" in cells and "target" in cells:
            pairs.append(attribute_pair(cells["base"], cells["target"]))

    n = len(pairs)
    cats = Counter(p.category for p in pairs)
    b_pass = sum(p.base_pass for p in pairs)
    t_pass = sum(p.target_pass for p in pairs)
    collapses = [p for p in pairs if p.base_pass and not p.target_pass]
    n_col = len(collapses)

    # Probe depth stratification on target runs where base passed (pure adaptation conditional)
    base_solved = [p for p in pairs if p.base_pass]
    strat = {}
    for bucket_name, pred in [
        ("0_probes", lambda p: p.target_probe.tier1a_count == 0),
        ("1_probe", lambda p: p.target_probe.tier1a_count == 1),
        ("ge2_probes", lambda p: p.target_probe.tier1a_count >= 2),
        ("tier0_probed", lambda p: p.target_probe.tier0_probed),
        ("tier0_unprobed", lambda p: not p.target_probe.tier0_probed),
    ]:
        sub = [p for p in base_solved if pred(p)]
        strat[bucket_name] = {
            "n": len(sub),
            "target_pass_pct": round(100.0 * sum(p.target_pass for p in sub) / len(sub), 1) if sub else None,
        }

    # Layer breakdown
    by_layer: Dict[str, Dict[str, Any]] = {}
    for lay in sorted({p.layer for p in pairs if p.layer}):
        sub = [p for p in pairs if p.layer == lay]
        sub_col = [p for p in sub if p.base_pass and not p.target_pass]
        by_layer[lay] = {
            "n": len(sub),
            "base_pct": round(100.0 * sum(p.base_pass for p in sub) / len(sub), 1),
            "target_pct": round(100.0 * sum(p.target_pass for p in sub) / len(sub), 1),
            "collapses": len(sub_col),
            "unprobed_fail": sum(1 for p in sub_col if p.category == "UNPROBED_BLIND_FAIL"),
            "observed_action_gap": sum(1 for p in sub_col if p.category == "OBSERVED_ACTION_GAP"),
            "shallow_fail": sum(1 for p in sub_col if p.category == "SHALLOW_OR_MISDIAGNOSED"),
            "premature_exit_pct": round(100.0 * sum(p.premature_exit for p in sub_col) / len(sub_col), 1) if sub_col else 0.0,
        }

    return {
        "total_valid_pairs": n,
        "invalid_runs_skipped": invalids,
        "base_pass_pct": round(100.0 * b_pass / n, 1) if n else 0.0,
        "target_pass_pct": round(100.0 * t_pass / n, 1) if n else 0.0,
        "shift_drop_pp": round(100.0 * (t_pass - b_pass) / n, 1) if n else 0.0,
        "survival_pct": round(100.0 * sum(p.base_pass and p.target_pass for p in pairs) / b_pass, 1) if b_pass else 0.0,
        "counterfactual_collapses": n_col,
        "collapse_breakdown": {
            "unprobed_blind_fail": cats["UNPROBED_BLIND_FAIL"],
            "observed_action_gap": cats["OBSERVED_ACTION_GAP"],
            "shallow_or_misdiagnosed": cats["SHALLOW_OR_MISDIAGNOSED"],
            "premature_exit_count": sum(p.premature_exit for p in collapses),
            "premature_exit_pct": round(100.0 * sum(p.premature_exit for p in collapses) / n_col, 1) if n_col else 0.0,
        },
        "all_categories": dict(cats),
        "probe_stratification_given_base_pass": strat,
        "by_layer": by_layer,
        "pairs": [dataclasses.asdict(p) for p in pairs],
    }
