"""LangGraph triage state machine: classify -> verify -> (retest once) -> decide.

State is plain JSON-serialisable dictionaries so it can be checkpointed or logged.
Only ambiguous findings (``needs_review``) enter the verifier; deterministic
config/informational decisions are made by the rule pack first.
"""

from __future__ import annotations

from typing import Any, TypedDict

from langgraph.graph import END, StateGraph

from triagegraph.agents.verifier import FIXED_TOOL_PERMISSIONS, Verifier
from triagegraph.models import Finding
from triagegraph.triage.filters import decide


class TriageState(TypedDict, total=False):
    finding: dict[str, Any]
    group: str
    decision: dict[str, Any]
    verdict: dict[str, Any]
    hits: list[dict[str, Any]]
    citations: list[str]
    remediation: dict[str, Any] | None
    decided_by: str
    model_calls: int
    tokens: int
    retest_count: int
    retest_pending: bool
    retest_note: str
    permissions: list[str]


def classify_node(state: TriageState) -> dict[str, Any]:
    finding = Finding.model_validate(state["finding"])
    decision = decide(finding)
    group = decision.group
    return {
        "group": group,
        "decision": {
            "keep": decision.keep,
            "reason": decision.reason,
            "category": decision.category.value,
            "verdict": decision.verdict.value,
            "group": decision.group,
        },
        "decided_by": f"rule:{decision.reason}",
        "retest_pending": False,
        "permissions": sorted(state.get("permissions", FIXED_TOOL_PERMISSIONS)),
    }


def route_after_classify(state: TriageState) -> str:
    decision = state.get("decision", {})
    if decision.get("keep") and decision.get("verdict") == "needs_review":
        return "verify"
    return "decide"


def verify_node_factory(verifier: Verifier):
    def verify_node(state: TriageState) -> dict[str, Any]:
        finding = Finding.model_validate(state["finding"])
        verification = verifier.verify(
            finding,
            group=state.get("group", "other"),
            retest_count=int(state.get("retest_count", 0)),
        )
        return {
            "verdict": verification.output.model_dump(mode="json"),
            "hits": [hit.model_dump(mode="json") for hit in verification.hits],
            "citations": verification.citations,
            "remediation": (
                verification.remediation.model_dump(mode="json")
                if verification.remediation
                else None
            ),
            "decided_by": (
                "graph:verifier+rag" if verifier.store is not None else "graph:verifier"
            ),
            "model_calls": int(state.get("model_calls", 0)) + verification.model_calls,
            "tokens": int(state.get("tokens", 0)) + verification.tokens,
            "retest_pending": verification.retest_pending,
            "retest_note": state.get("retest_note", ""),
        }

    return verify_node


def route_after_verify(state: TriageState) -> str:
    if state.get("retest_pending") and int(state.get("retest_count", 0)) < 1:
        return "retest"
    return "decide"


def retest_node_factory(verifier: Verifier):
    def retest_node(state: TriageState) -> dict[str, Any]:
        count = int(state.get("retest_count", 0))
        if count >= 1 or verifier.retest_fn is None:
            return {"retest_pending": False, "retest_count": count}
        finding = Finding.model_validate(state["finding"])
        if verifier.scope is not None and not verifier.scope.is_allowed(finding.matched_at):
            return {
                "retest_pending": False,
                "retest_count": count,
                "retest_note": "retest refused: target outside scope",
            }
        try:
            observation = verifier.retest_fn(finding)
        except Exception as exc:  # noqa: BLE001 - a failed retest must not widen scope
            observation = f"retest failed: {exc}"
        return {
            "retest_pending": False,
            "retest_count": count + 1,
            "retest_note": str(observation)[:500],
        }

    return retest_node


def decide_node(state: TriageState) -> dict[str, Any]:
    decision = state.get("decision", {})
    if state.get("verdict"):
        return {}
    verdict = {
        "verdict": decision.get("verdict", "needs_review"),
        "category": decision.get("category", "vulnerability"),
        "severity": state.get("finding", {}).get("severity", "info"),
        "confidence": 0.75 if decision.get("verdict") == "config_issue" else 0.4,
        "root_cause_group": state.get("group", "other"),
        "rationale": decision.get("reason", ""),
        "citations": [],
        "needs_retest": False,
        "remediation_steps": [],
    }
    return {"verdict": verdict, "citations": [], "remediation": None}


def build_graph(verifier: Verifier):
    graph = StateGraph(TriageState)
    graph.add_node("classify", classify_node)
    graph.add_node("verify", verify_node_factory(verifier))
    graph.add_node("retest", retest_node_factory(verifier))
    graph.add_node("decide", decide_node)
    graph.set_entry_point("classify")
    graph.add_conditional_edges(
        "classify",
        route_after_classify,
        {"verify": "verify", "decide": "decide"},
    )
    graph.add_conditional_edges(
        "verify",
        route_after_verify,
        {"retest": "retest", "decide": "decide"},
    )
    graph.add_edge("retest", "verify")
    graph.add_edge("decide", END)
    return graph.compile()


def initial_state(
    finding: Finding,
    *,
    group: str = "other",
    permissions: frozenset[str] = FIXED_TOOL_PERMISSIONS,
) -> TriageState:
    return {
        "finding": finding.model_dump(mode="json"),
        "group": group,
        "hits": [],
        "citations": [],
        "remediation": None,
        "model_calls": 0,
        "tokens": 0,
        "retest_count": 0,
        "retest_pending": False,
        "retest_note": "",
        "permissions": sorted(permissions),
    }
