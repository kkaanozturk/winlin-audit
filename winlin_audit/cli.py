from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from winlin_audit.diff import compare_reports
from winlin_audit.engine import run_audit
from winlin_audit.report import render_html, render_json, render_markdown, render_table


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="winlin-audit",
        description="Cross-platform Linux & Windows security baseline auditor",
    )
    p.add_argument("--format", choices=["table", "json", "md", "html"], default="table")
    p.add_argument("--output", type=Path, help="Write report to file instead of stdout")
    p.add_argument("--baseline", type=Path, help="Compare against a previous JSON report")
    p.add_argument("--min-score", type=int, default=0, help="Exit non-zero if score is below threshold")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = run_audit()

    renderers = {
        "table": render_table,
        "json": render_json,
        "md": render_markdown,
        "html": render_html,
    }
    rendered = renderers[args.format](report)

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    if args.baseline and args.baseline.exists():
        old_data = json.loads(args.baseline.read_text(encoding="utf-8"))
        drifts = compare_reports(old_data, report.to_dict())
        if drifts:
            sys.stderr.write(f"Detected {len(drifts)} baseline drift(s):\n")
            for d in drifts:
                sys.stderr.write(f"  - {d.check_id}: {d.previous} -> {d.current}\n")

    if report.score < args.min_score:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
