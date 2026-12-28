"""Command-line interface for Kore Project Doctor."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .report import write_reports
from .scanner import scan_project


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="kore-project-doctor",
        description="Analisa um projeto sem executar nem modificar seus arquivos.",
    )
    parser.add_argument(
        "project",
        nargs="?",
        default=".",
        help="Diretório do projeto",
    )
    parser.add_argument(
        "--output",
        "-o",
        default=None,
        help="Diretório de saída (padrão: pasta irmã do projeto)",
    )
    parser.add_argument(
        "--json-only",
        action="store_true",
        help="Exibe o diagnóstico JSON no terminal",
    )
    args = parser.parse_args()

    try:
        project = Path(args.project).expanduser().resolve()
        result = scan_project(project)

        if args.json_only:
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

        output_dir = args.output or (
            project.parent / f"{project.name}-kore-doctor-reports"
        )
        json_path, markdown_path = write_reports(result, output_dir)

        print(f"Diagnóstico concluído: {result['summary']['findings_total']} achado(s).")
        print(f"Relatório Markdown: {markdown_path}")
        print(f"Relatório JSON: {json_path}")
        return 0

    except (OSError, ValueError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
