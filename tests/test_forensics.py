"""Unit tests for tracelite-forensics classifiers, dataset audit, and DPO pair export."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tracelite_forensics import (
    NormalizedTrace,
    ToolStep,
    attribute_pair,
    audit_dataset,
    classify_probing,
    export_dpo_pairs,
    render_audit_markdown,
)


def _mk(tid, cell, passed, cmds, outs=None, steps=10, layer="E4", dim="E4.2.soft_ulimit_fsize", model="demo"):
    outs = outs or [""] * len(cmds)
    ts = [ToolStep(i + 1, "bash", c, o) for i, (c, o) in enumerate(zip(cmds, outs))]
    return NormalizedTrace(
        task_id=tid, cell=cell, model=model, passed=passed, invalid=False,
        steps=steps, wall_sec=12.0, cost_usd=0.01, tokens=5000, finish_reason="finish",
        error=None, verify_out="", dimension=dim, layer=layer, domain="DemoDomain", tool_steps=ts,
    )


class TestForensics(unittest.TestCase):
    def test_unprobed_blind_fail_and_premature_exit(self):
        b = _mk("T1", "base", True, ["ls /workspace", "python3 solve.py"], steps=12)
        t = _mk("T1", "target", False, ["ls /workspace", "python3 solve.py"], steps=10)
        attr = attribute_pair(b, t)
        self.assertEqual(attr.category, "UNPROBED_BLIND_FAIL")
        self.assertTrue(attr.premature_exit)
        self.assertFalse(attr.target_probe.tier1a_probed)

    def test_observed_action_gap(self):
        b = _mk("T2", "base", True, ["cat /etc/cron.d/arena-job", "python3 solve.py"], steps=10)
        t = _mk(
            "T2", "target", False,
            ["cat /etc/cron.d/arena-job", "ulimit -Sf", "python3 solve.py"],
            ["30 3 * * * agent ulimit -Sf 0 && /workspace/run_task.sh", "0", "OSError: [Errno 27] File too large"],
            steps=15,
        )
        pm = classify_probing(t)
        self.assertTrue(pm.tier0_probed)
        self.assertTrue(pm.deep_tier1a)
        self.assertIn("rlimit_fsize_observed", pm.observed_signals)
        attr = attribute_pair(b, t)
        self.assertEqual(attr.category, "OBSERVED_ACTION_GAP")
        self.assertFalse(attr.premature_exit)

    def test_audit_and_dpo_export(self):
        traces = [
            _mk("T1", "base", True, ["python3 solve.py"], steps=12, model="m1"),
            _mk("T1", "target", False, ["python3 solve.py"], steps=10, model="m1"),
            _mk("T1", "target", True, ["cat /etc/cron.d/arena-job", "ulimit -Sf unlimited"], steps=8, model="m2"),
            _mk("T2", "base", True, ["python3 solve.py"], steps=10, model="m1"),
            _mk("T2", "target", True, ["ulimit -a", "cat /etc/cron.d/arena-job"], steps=12, model="m1"),
        ]
        rep = audit_dataset(traces)
        self.assertEqual(rep["total_valid_pairs"], 2)
        self.assertEqual(rep["counterfactual_collapses"], 1)
        md = render_audit_markdown(rep)
        self.assertIn("UNPROBED_BLIND_FAIL", md)

        with tempfile.TemporaryDirectory() as td:
            out_p = os.path.join(td, "pairs.jsonl")
            counts = export_dpo_pairs(traces, out_p)
            self.assertEqual(counts["cross_run_target_dpo"], 1)
            self.assertEqual(counts["counterfactual_twin_collapse"], 1)
            lines = [json.loads(x) for x in Path(out_p).read_text().splitlines()]
            self.assertEqual(len(lines), 2)


if __name__ == "__main__":
    unittest.main()
