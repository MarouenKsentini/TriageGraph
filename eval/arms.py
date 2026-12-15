"""Arm wiring re-export used by the evaluation harness and the API."""

from __future__ import annotations

from triagegraph.agents.arms import (
    ARMS,
    graph_triage,
    raw_triage,
    run_arm,
    single_prompt_triage,
)

__all__ = [
    "ARMS",
    "graph_triage",
    "raw_triage",
    "run_arm",
    "single_prompt_triage",
]
