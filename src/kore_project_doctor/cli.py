"""Command-line interface for Kore Project Doctor."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import DoctorConfig, load_config, load_config_str
from .history import HistoryDB
from .linters import linters_summary
from .mcp_server import run_mcp
from .report import write_reports
from .scanner import scan_project


def main() -> int:
    from . import __version__

    parser = argparse.ArgumentParser(
        prog="kore-project-doctor",
        description="Analisa um projeto sem executar nem modificar seus arquivos.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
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
    parser.add_argument(
        "--config",
        "-c",
        default=None,
        help="Caminho para o arquivo kore-doctor.toml (padrão: procura na raiz do projeto)",
    )
    parser.add_argument(
        "--sarif",
        action="store_true",
        default=None,
        help="Emite também relatório SARIF 2.1.0",
    )
    parser.add_argument(
        "--no-score",
        action="store_true",
        default=False,
        help="Desativa a pontuação de saúde A–F",
    )
    parser.add_argument(
        "--fail-on",
        default=None,
        help="Sai com código 2 se houver achados nesta severidade ou acima (critical, high, medium, low, info)",
    )
    parser.add_argument(
        "--no-mask",
        action="store_true",
        default=False,
        help="Desativa o mascaramento de valores de segredo nos achados",
    )
    parser.add_argument(
        "--history",
        default=None,
        help="Caminho para o banco SQLite de histórico de análises (opcional)",
    )
    parser.add_argument(
        "--linters",
        action="store_true",
        default=False,
        help="Executa linters locais detectados (ruff, eslint, tsc, golangci-lint, mypy, bandit)",
    )
    parser.add_argument(
        "--mcp",
        action="store_true",
        default=False,
        help="Inicia o servidor MCP stdio para o agente do Kore",
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        default=False,
        help="Inicia a UI local no navegador (servidor somente leitura em 127.0.0.1)",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host do servidor local (padrão: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Porta do servidor local (padrão: 8765)",
    )
    parser.add_argument(
        "--open",
        action="store_true",
        default=False,
        help="Abre o navegador automaticamente ao usar --serve",
    )
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        default=False,
        help="Permite bind em host não-loopback com --serve (use só em rede confiável; sem autenticação)",
    )

    args = parser.parse_args()

    if args.mcp:
        run_mcp()
        return 0

    if args.serve:
        from .server import serve

        serve(host=args.host, port=args.port, open_browser=args.open, allow_remote=args.allow_remote)
        return 0

    try:
        project = Path(args.project).expanduser().resolve()

        config: DoctorConfig | None = None
        if args.config:
            config_path = Path(args.config).expanduser().resolve()
            if config_path.is_file():
                text = config_path.read_text(encoding="utf-8")
                config = load_config_str(text)
        else:
            config = load_config(project)

        # Sobrescritas por CLI (prioridade: CLI > config)
        if args.sarif is True:
            config.sarif = True
        if args.no_score:
            config.score = False
        if args.no_mask:
            config.mask_secrets = False
        # --fail-on só sobrescreve quando informado explicitamente.
        # Sem --fail-on, não aplica limiar automático (comportamento existente).
        if args.fail_on is not None:
            config.fail_on = args.fail_on
        else:
            config.fail_on = None

        history_db: HistoryDB | None = None
        if args.history:
            history_db = HistoryDB(args.history)

        result = scan_project(
            project,
            config,
            history_db=history_db,
            run_linters=args.linters,
        )

        if args.json_only:
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

        output_dir = args.output or (
            project.parent / f"{project.name}-kore-doctor-reports"
        )
        json_path, markdown_path, sarif_path = write_reports(result, output_dir, config)

        print(f"Diagnóstico concluído: {result['summary']['findings_total']} achado(s).")
        print(f"Relatório Markdown: {markdown_path}")
        print(f"Relatório JSON: {json_path}")
        if sarif_path:
            print(f"Relatório SARIF: {sarif_path}")
        if result.get("score"):
            print(f"Pontuação de saúde: {result['score']['score']} / 100 — Grau {result['score']['grade']}")

        # Histórico de análises
        if history_db is not None:
            runs = history_db.list_runs(project.name, limit=5)
            print(f"Histórico salvo: {len(runs)} execução(ões) para '{project.name}'.")

        # Linters locais
        if args.linters:
            linters = result.get("linters", {})
            if linters:
                print("\n" + linters_summary({k: type("LR", (), {"available": v.get("available", False), "version": v.get("version")})() for k, v in linters.items()}))
                for name, lr in linters.items():
                    if lr.get("error"):
                        print(f"  [{name}] erro: {lr['error']}")
            else:
                print("\nNenhum linter local disponível.")

        # Fail-on threshold
        fail_on = config.fail_on
        if fail_on is not None:
            summary = result["summary"]
            findings_by_severity = summary.get("findings_by_severity", {})
            order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            fail_level = order.get(fail_on, 4)
            triggered = False
            for sev, level in order.items():
                if level <= fail_level and findings_by_severity.get(sev, 0) > 0:
                    triggered = True
                    break
            if triggered:
                print(
                    f"Falha no limiar --fail-on={fail_on}: achados em {fail_on} ou acima detectados.",
                    file=sys.stderr,
                )
                return 2

        return 0

    except (OSError, ValueError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
