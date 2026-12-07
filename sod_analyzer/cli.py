"""CLI for FSI IAM Segregation of Duties Analyzer."""

import argparse
import json
from pathlib import Path
import sys
from typing import List, Optional

from sod_analyzer.engine import SodAnalyzer, SodViolation


def format_markdown(violations: List[SodViolation]) -> str:
    if not violations:
        return "# FSI SoD Audit Report\n\nNo Segregation of Duties violations detected.\n"
    lines = [
        "# FSI SoD Audit Report",
        "",
        "| Severity | Rule ID | Principal | Conflicting Roles | Framework |",
        "|---|---|---|---|---|",
    ]
    for v in violations:
        roles = ", ".join(f"`{r}`" for r in v.matched_roles)
        lines.append(f"| {v.severity.upper()} | `{v.rule_id}` | `{v.principal}` | {roles} | {v.framework} |")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="fsi-sod", description="Analyze IAM bindings for FSI SoD conflicts.")
    parser.add_argument("bindings_file", type=Path, help="Path to IAM bindings JSON file.")
    parser.add_argument("--format", choices=["json", "markdown"], default="markdown")
    args = parser.parse_args(argv)

    data = json.loads(args.bindings_file.read_text(encoding="utf-8"))
    analyzer = SodAnalyzer()
    violations = analyzer.analyze(data.get("bindings", []))

    if args.format == "json":
        print(json.dumps([v.to_dict() for v in violations], indent=2))
    else:
        print(format_markdown(violations))
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
