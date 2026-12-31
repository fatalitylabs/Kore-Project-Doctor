#!/usr/bin/env python3
"""Pre-commit hook do Kore Project Doctor.

Barras o commit se houver achados críticos ou altos na varredura estática
do projeto. Para pular uma vez: git commit --no-verify.
"""
from __future__ import annotations

import sys
from pathlib import Path

from .config import load_config
from .scanner import scan_project


def main() -> int:
    root = Path.cwd()
    config = load_config(root)
    config.fail_on = "high"  # barrar em crítico ou alto

    try:
        result = scan_project(root, config)
    except (OSError, ValueError) as exc:
        print(f"Kore Project Doctor pre-commit: erro ao analisar: {exc}", file=sys.stderr)
        return 1

    findings_by_severity = result["summary"].get("findings_by_severity", {})
    critical = findings_by_severity.get("critical", 0)
    high = findings_by_severity.get("high", 0)

    if critical > 0 or high > 0:
        print(
            f"Kore Project Doctor pre-commit: {critical} crítico(s) e {high} alto(s) detectado(s). "
            f"Commit barrado. Use `git commit --no-verify` para pular uma vez.",
            file=sys.stderr,
        )
        return 1

    print(
        f"Kore Project Doctor pre-commit: OK ({result['summary']['findings_total']} achado(s), nenhum crítico/alto)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
