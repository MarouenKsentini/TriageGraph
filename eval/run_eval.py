"""Evaluation harness: run the five arms on the golden labels and write docs/results.md.

Examples:
    uv run python -m eval.run_eval --arm A1_deterministic --gate 0.80 --no-write
    uv run python -m eval.run_eval --runs 3
"""

from __future__ import annotations

import argparse
import statistics
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from eval.metrics import (
    binary_scores,
    build_label_index,
    predictions_from_report,
)
from triagegraph.agents.arms import ARMS, run_arm
from triagegraph.agents.model_factory import ModelConfigError, get_model
from triagegraph.models import SEVERITY_RANK, Severity
from triagegraph.rag.store import CheatSheetStore
from triagegraph.triage.normalise import load_findings

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_GOLDEN_DIR = REPO_ROOT / "eval" / "golden"
DEFAULT_RESULTS = REPO_ROOT / "docs" / "results.md"


@dataclass(frozen=True)
class GoldenCase:
    name: str
    artifact: Path
    target: str
    labels: dict[str, dict[str, Any]]


def load_cases(golden_dir: Path | None = None) -> list[GoldenCase]:
    directory = golden_dir or DEFAULT_GOLDEN_DIR
    cases: list[GoldenCase] = []
    for path in sorted(directory.glob("*.yaml")):
        payload = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        artifact = Path(payload["artifact"])
        if not artifact.is_absolute():
            artifact = REPO_ROOT / artifact
        if not artifact.exists():
            raise FileNotFoundError(f"golden artifact missing: {artifact}")
        labels = build_label_index(payload.get("labels") or {})
        if not labels:
            raise ValueError(f"golden file has no labels: {path}")
        cases.append(
            GoldenCase(
                name=str(payload.get("name") or path.stem),
                artifact=artifact,
                target=str(payload.get("target") or "unknown"),
                labels=labels,
            )
        )
    if not cases:
        raise FileNotFoundError(f"no golden YAML files in {directory}")
    return cases


def _evaluate_once(
    arm: str,
    cases: list[GoldenCase],
    *,
    model,
    store: CheatSheetStore,
) -> dict[str, Any]:
    y_true: list[bool] = []
    y_pred: list[bool] = []
    per_severity_true: dict[str, list[bool]] = {}
    per_severity_pred: dict[str, list[bool]] = {}
    kept = dropped = unique = model_calls = tokens = 0
    cost = 0.0
    latencies_ms: list[float] = []
    for case in cases:
        findings = load_findings(case.artifact)
        started = time.perf_counter()
        report = run_arm(
            arm,
            findings,
            target=case.target,
            model=model,
            store=store,
            scope=None,
        )
        latencies_ms.append((time.perf_counter() - started) * 1000)
        t, p, ids = predictions_from_report(report, case.labels)
        y_true.extend(t)
        y_pred.extend(p)
        by_id = {item.finding.id: item for item in report.findings}
        for fid, truth, pred in zip(ids, t, p, strict=True):
            entry = case.labels[fid]
            severity = entry.get("severity")
            if not severity and fid in by_id:
                severity = by_id[fid].triage.severity.value
            sev = str(severity or "unknown")
            per_severity_true.setdefault(sev, []).append(truth)
            per_severity_pred.setdefault(sev, []).append(pred)
        kept += report.metrics.kept
        dropped += report.metrics.dropped
        unique += report.metrics.unique
        model_calls += report.metrics.model_calls
        tokens += report.metrics.tokens
        cost += report.metrics.cost_usd

    scores = binary_scores(y_true, y_pred)
    per_severity = {
        severity: binary_scores(per_severity_true[severity], per_severity_pred[severity])
        for severity in sorted(
            per_severity_true,
            key=lambda value: (
                SEVERITY_RANK.get(Severity(value), -1)
                if value in Severity._value2member_map_
                else -1
            ),
        )
    }
    return {
        "arm": arm,
        "precision": scores["precision"],
        "recall": scores["recall"],
        "f1": scores["f1"],
        "tp": scores["tp"],
        "fp": scores["fp"],
        "fn": scores["fn"],
        "tn": scores["tn"],
        "labelled": len(y_true),
        "kept": kept,
        "dropped": dropped,
        "unique": unique,
        "model_calls": model_calls,
        "tokens": tokens,
        "cost_usd": round(cost, 6),
        "latency_ms": latencies_ms,
        "per_severity": per_severity,
    }


def _median_numeric(values: list[float]) -> float:
    return float(statistics.median(values))


def evaluate_arm(
    arm: str,
    cases: list[GoldenCase],
    *,
    runs: int = 3,
    model_name: str | None = None,
) -> dict[str, Any]:
    model = get_model(model_name) if arm in {"A2_verifier", "A3_full", "B1_single_prompt"} else None
    store = CheatSheetStore.from_corpus() if arm == "A3_full" else None
    assert store is not None or arm != "A3_full"
    run_results = [
        _evaluate_once(arm, cases, model=model, store=store)  # type: ignore[arg-type]
        for _ in range(max(1, runs))
    ]
    first = run_results[0]
    latencies = [r["latency_ms"] for r in run_results]
    all_latencies = sorted(value for run in latencies for value in run)
    return {
        "arm": arm,
        "runs": len(run_results),
        "precision": _median_numeric([r["precision"] for r in run_results]),
        "recall": _median_numeric([r["recall"] for r in run_results]),
        "f1": _median_numeric([r["f1"] for r in run_results]),
        "tp": int(_median_numeric([r["tp"] for r in run_results])),
        "fp": int(_median_numeric([r["fp"] for r in run_results])),
        "fn": int(_median_numeric([r["fn"] for r in run_results])),
        "tn": int(_median_numeric([r["tn"] for r in run_results])),
        "labelled": first["labelled"],
        "kept": first["kept"],
        "dropped": first["dropped"],
        "unique": first["unique"],
        "model_calls": first["model_calls"],
        "tokens": first["tokens"],
        "cost_usd": first["cost_usd"],
        "latency_p50_ms": round(
            statistics.median(
                [statistics.median([x for x in run]) if run else 0.0 for run in latencies]
            ),
            2,
        ),
        "latency_p95_ms": round(
            all_latencies[min(len(all_latencies) - 1, int(0.95 * len(all_latencies)))]
            if all_latencies
            else 0.0,
            2,
        ),
        "latency_min_ms": round(min(all_latencies) if all_latencies else 0.0, 2),
        "latency_max_ms": round(max(all_latencies) if all_latencies else 0.0, 2),
        "per_severity": first["per_severity"],
        "model_name": model.name if model is not None else "none (deterministic rules)",
    }


def format_markdown(
    results: list[dict[str, Any]], cases: list[GoldenCase], golden_count: int
) -> str:
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Measured results",
        "",
        "Generated by `uv run python -m eval.run_eval` — do not hand-edit.",
        "",
        f"- Generated: {now}",
        f"- Golden set: {golden_count} labelled unique findings across {len(cases)} artifact(s): "
        + ", ".join(f"`{case.name}` ({len(case.labels)})" for case in cases),
        "- Exclusions: 0 (all goldens scored)",
        f"- Runs per arm: {results[0]['runs'] if results else 0}",
        "- Model for LLM arms: "
        + ", ".join(sorted({str(r["model_name"]) for r in results}))
        + " (set `TRIAGEGRAPH_MODEL=gemini` + `GOOGLE_API_KEY` for a real run)",
        "",
        "## Overall",
        "",
        "| Arm | Precision | Recall | F1 | Kept | Dropped | Model calls | Tokens | Cost (USD) | p50 latency (ms) |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(
            f"| `{r['arm']}` | {r['precision']:.3f} | {r['recall']:.3f} | {r['f1']:.3f} | "
            f"{r['kept']} | {r['dropped']} | {r['model_calls']} | {r['tokens']} | "
            f"{r['cost_usd']:.4f} | {r['latency_p50_ms']} |"
        )
    lines.extend(
        [
            "",
            "Latency is wall-clock for the whole golden set per run (min/max across runs):",
            "",
            "| Arm | min (ms) | max (ms) |",
            "|---|---|---|",
        ]
    )
    for r in results:
        lines.append(f"| `{r['arm']}` | {r['latency_min_ms']} | {r['latency_max_ms']} |")

    lines.extend(
        [
            "",
            "## Per severity (F1)",
            "",
            "| Arm | Severity | Precision | Recall | F1 |",
            "|---|---|---|---|---|",
        ]
    )
    for r in results:
        for severity, s in r.get("per_severity", {}).items():
            lines.append(
                f"| `{r['arm']}` | {severity} | {s['precision']:.3f} | {s['recall']:.3f} | "
                f"{s['f1']:.3f} |"
            )
    lines.extend(
        [
            "",
            "## Notes and limits",
            "",
            "- The default offline model is `StubModel`: deterministic keyword heuristics, not a real",
            "  LLM. Tokens and cost are therefore measured as 0 for the stub arms; a real Gemini run",
            "  is configurable (`TRIAGEGRAPH_MODEL=gemini`) but its numbers are not claimed here",
            "  until it is run and recorded.",
            "- The golden set is small and built from the committed ZAP and Nuclei fixtures, not a live",
            "  scan; labels are binary actionable/non-actionable for precision/recall/F1.",
            "- Latency is process wall-clock on this machine and will vary slightly between runs.",
            "- Soft-404 probing is wired in the live API path; offline arms record",
            "  `soft_404_checked = false`.",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run evaluation arms against golden labels.")
    parser.add_argument("--arm", action="append", choices=ARMS, help="arm(s) to run; default all")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--gate", type=float, default=None, help="minimum precision required")
    parser.add_argument("--out", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--no-write", action="store_true")
    parser.add_argument("--model", choices=["stub", "gemini"], default=None)
    parser.add_argument("--golden", type=Path, default=DEFAULT_GOLDEN_DIR)
    args = parser.parse_args(argv)

    cases = load_cases(args.golden)
    arms = args.arm or list(ARMS)
    try:
        results = [evaluate_arm(arm, cases, runs=args.runs, model_name=args.model) for arm in arms]
    except ModelConfigError as exc:
        print(f"model configuration error: {exc}")
        return 2

    golden_count = sum(len(case.labels) for case in cases)
    markdown = format_markdown(results, cases, golden_count)
    print(markdown)
    if not args.no_write:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(markdown, encoding="utf-8")
    if args.gate is not None:
        failing = [r["arm"] for r in results if r["precision"] < args.gate]
        if failing:
            print(f"GATE FAILED: precision below {args.gate} for {', '.join(failing)}")
            return 1
        print(f"GATE OK: all selected arms have precision >= {args.gate}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
