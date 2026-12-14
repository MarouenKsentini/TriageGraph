"""Command line entry point, so the pipeline is usable before the API exists.

uv run python -m triagegraph.cli data\\zap_juiceshop.json
uv run python -m triagegraph.cli data\\nuclei.jsonl --json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from triagegraph.pipeline import funnel_lines, run_scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="triagegraph", description="Deterministic triage of a saved scanner artifact."
    )
    parser.add_argument("artifact", type=Path, help="ZAP JSON report or Nuclei JSONL file")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    parser.add_argument("--out", type=Path, help="write the full report JSON to this path")
    parser.add_argument(
        "--mode", default="A1_deterministic", help="arm name recorded in the report"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.artifact.exists():
        print(f"artifact not found: {args.artifact}", file=sys.stderr)
        return 2

    report = run_scan(args.artifact, mode=args.mode)
    if args.json:
        print(report.model_dump_json(indent=2))
    else:
        for line in funnel_lines(report):
            print(line)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report.model_dump(mode="json"), indent=2), encoding="utf-8")
        print(f"\nreport written: {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
