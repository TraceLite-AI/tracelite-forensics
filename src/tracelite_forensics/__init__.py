"""tracelite-forensics: Unified coding-agent trajectory forensics & failure attribution SDK."""
from .adapters import NormalizedTrace, ToolStep, load_envbench_runs, load_generic_jsonl
from .classifiers import (
    ProbeMetrics,
    PairAttribution,
    classify_probing,
    detect_observed_constraints,
    attribute_pair,
    audit_dataset,
)
from .exporter import export_dpo_pairs, render_audit_markdown

__all__ = [
    "NormalizedTrace",
    "ToolStep",
    "ProbeMetrics",
    "PairAttribution",
    "load_envbench_runs",
    "load_generic_jsonl",
    "classify_probing",
    "detect_observed_constraints",
    "attribute_pair",
    "audit_dataset",
    "export_dpo_pairs",
    "render_audit_markdown",
]
__version__ = "0.1.0"
