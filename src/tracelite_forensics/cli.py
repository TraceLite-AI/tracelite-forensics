"""CLI entry point for tracelite-forensics."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .adapters import load_envbench_runs, load_generic_jsonl
from .classifiers import audit_dataset
from .exporter import export_dpo_pairs, render_audit_markdown


def _load_any(args) -> list:
    traces = []
    for rd in (args.run_dir or []):
        traces.extend(load_envbench_runs(rd, inventory_path=args.inventory, model_filter=args.model))
    for jf in (args.jsonl or []):
        traces.extend(load_generic_jsonl(jf))
    return traces


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="tracelite-forensics",
        description="Unified coding-agent execution trace forensics, probing attribution, and preference-pair export.",
    )
    sub = ap.add_subparsers(dest="cmd")

    for name, help_txt in [
        ("audit", "Audit paired trajectories for OS probing, stdout action gaps, and premature exit"),
        ("export-pairs", "Export high-leverage DPO & counterfactual twin-collapse JSONL datasets"),
    ]:
        p = sub.add_parser(name, help=help_txt)
        p.add_argument("--run-dir", action="append", default=[], help="TwinEnv / env-shift run directory (repeatable)")
        p.add_argument("--jsonl", action="append", default=[], help="Normalized JSONL trace file (repeatable)")
        p.add_argument("--inventory", default=None, help="Optional inventory JSON for domain/layer metadata")
        p.add_argument("--model", default=None, help="Filter to a single model name")
        if name == "audit":
            p.add_argument("--format", choices=("markdown", "json"), default="markdown")
            p.add_argument("--out", default=None, help="Optional output file path")
        else:
            p.add_argument("--out", required=True, help="Output JSONL path for exported pairs")

    args = ap.parse_args(argv if argv is not None else sys.argv[1:])
    if args.cmd == "audit":
        traces = _load_any(args)
        rep = audit_dataset(traces)
        text = json.dumps(rep, indent=2, ensure_ascii=False) if args.format == "json" else render_audit_markdown(rep)
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"Wrote forensic audit -> {args.out}")
        else:
            print(text)
        return 0

    if args.cmd == "export-pairs":
        traces = _load_any(args)
        counts = export_dpo_pairs(traces, args.out)
        print(f"Exported pairs -> {args.out} | counts={counts}")
        return 0

    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
