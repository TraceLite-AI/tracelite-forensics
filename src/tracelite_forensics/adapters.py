"""Trace adapters normalizing EnvBench / Env-Arena, TwinEnv, Harbor, and generic JSONL runs."""
from __future__ import annotations

import dataclasses
import glob
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclasses.dataclass
class ToolStep:
    step: int
    tool: str
    command: str
    output: str


@dataclasses.dataclass
class NormalizedTrace:
    task_id: str
    cell: str                    # "base" | "target" | "single"
    model: str
    passed: bool
    invalid: bool
    steps: int
    wall_sec: float
    cost_usd: float
    tokens: int
    finish_reason: str
    error: Optional[str]
    verify_out: str
    dimension: str
    layer: str
    domain: str
    tool_steps: List[ToolStep]
    source_path: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = dataclasses.asdict(self)
        d["n_bash"] = sum(1 for s in self.tool_steps if s.tool == "bash")
        return d


def _parse_envbench_trace(trace_path: str) -> List[ToolStep]:
    steps: List[ToolStep] = []
    if not os.path.isfile(trace_path):
        return steps
    with open(trace_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if "tool" in ev:
                tool = str(ev.get("tool") or "")
                args = ev.get("args") or {}
                if isinstance(args, dict):
                    cmd = str(args.get("command") or args.get("cmd") or json.dumps(args, ensure_ascii=False))
                else:
                    cmd = str(args)
                steps.append(ToolStep(
                    step=int(ev.get("step") or len(steps)),
                    tool=tool,
                    command=cmd,
                    output=str(ev.get("output") or ""),
                ))
    return steps


def load_envbench_runs(
    run_dir: str,
    inventory_path: Optional[str] = None,
    model_filter: Optional[str] = None,
) -> List[NormalizedTrace]:
    """Load EnvBench / Env-Arena / TwinEnv `result.json` + `trace.jsonl` run trees."""
    inv_map: Dict[str, Dict[str, Any]] = {}
    if inventory_path and os.path.isfile(inventory_path):
        raw = json.loads(Path(inventory_path).read_text(encoding="utf-8"))
        items = raw["tasks"] if isinstance(raw, dict) and "tasks" in raw else raw
        for r in items:
            if isinstance(r, dict) and "id" in r:
                inv_map[r["id"]] = r

    pattern = os.path.join(run_dir, "*", "*", "agent-*", "result.json")
    traces: List[NormalizedTrace] = []
    for rf in sorted(glob.glob(pattern)):
        try:
            d = json.loads(Path(rf).read_text(encoding="utf-8"))
        except Exception:
            continue
        model = str(d.get("model") or Path(rf).parent.name.replace("agent-", "", 1))
        if model_filter and model != model_filter:
            continue
        tid = str(d.get("task") or Path(rf).parents[2].name)
        cell = str(d.get("cell") or Path(rf).parents[1].name)
        meta = inv_map.get(tid, {})
        u = d.get("usage") or {}
        tokens = int(u.get("prompt_tokens") or 0) + int(u.get("completion_tokens") or 0)
        tool_steps = _parse_envbench_trace(os.path.join(os.path.dirname(rf), "trace.jsonl"))
        traces.append(NormalizedTrace(
            task_id=tid,
            cell=cell,
            model=model,
            passed=bool(d.get("pass")) and not bool(d.get("invalid")),
            invalid=bool(d.get("invalid")) or d.get("pass") not in (True, False),
            steps=int(d.get("steps") or len(tool_steps)),
            wall_sec=float(d.get("total_wall") or d.get("wall") or 0.0),
            cost_usd=float(u.get("cost") or 0.0),
            tokens=tokens,
            finish_reason=str(d.get("finish") or ""),
            error=d.get("error"),
            verify_out=str(d.get("verify_out") or ""),
            dimension=str(d.get("dimension") or meta.get("dimension") or ""),
            layer=str(meta.get("layer") or (str(d.get("dimension") or "")[:2] if d.get("dimension") else "")),
            domain=str(meta.get("origin_benchmark") or "unknown"),
            tool_steps=tool_steps,
            source_path=rf,
        ))
    return traces


def load_generic_jsonl(path: str) -> List[NormalizedTrace]:
    """Load pre-normalized traces from a flat JSONL file (e.g., exported Harbor/OpenHands traces)."""
    traces: List[NormalizedTrace] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            steps = [
                ToolStep(
                    step=int(s.get("step", i)),
                    tool=str(s.get("tool", "bash")),
                    command=str(s.get("command", "")),
                    output=str(s.get("output", "")),
                )
                for i, s in enumerate(d.get("tool_steps") or [])
            ]
            traces.append(NormalizedTrace(
                task_id=str(d["task_id"]),
                cell=str(d.get("cell", "single")),
                model=str(d.get("model", "unknown")),
                passed=bool(d.get("passed", False)),
                invalid=bool(d.get("invalid", False)),
                steps=int(d.get("steps", len(steps))),
                wall_sec=float(d.get("wall_sec", 0.0)),
                cost_usd=float(d.get("cost_usd", 0.0)),
                tokens=int(d.get("tokens", 0)),
                finish_reason=str(d.get("finish_reason", "")),
                error=d.get("error"),
                verify_out=str(d.get("verify_out", "")),
                dimension=str(d.get("dimension", "")),
                layer=str(d.get("layer", "")),
                domain=str(d.get("domain", "unknown")),
                tool_steps=steps,
                source_path=path,
            ))
    return traces
