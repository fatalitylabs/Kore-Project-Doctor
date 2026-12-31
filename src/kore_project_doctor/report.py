"""Markdown report rendering and output helpers."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .sarif import build_sarif, write_sarif

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SEVERITY_LABEL = {
    "critical": "Crítico",
    "high": "Alto",
    "medium": "Médio",
    "low": "Baixo",
    "info": "Info",
}

CONFIDENCE_LABEL = {
    "CONFIRMED": "Confirmado",
    "HIGH": "Alta",
    "MEDIUM": "Média",
    "LOW": "Baixa",
}


def render_markdown(result: dict[str, Any]) -> str:
    """Render a diagnostic result as a human-readable Markdown report."""
    summary = result["summary"]
    score = result.get("score")
    lines = [
        f"# Diagnóstico: {result['project']}",
        "",
        f"Gerado por **{result['tool']} {result['version']}**.",
        "",
        "## Resumo",
        "",
        f"- Arquivos encontrados: {summary['files_discovered']}",
        f"- Arquivos de código: {summary['source_files']}",
        f"- Tecnologias: {', '.join(summary['technologies']) or 'Não identificadas'}",
        f"- Achados: {summary['findings_total']}",
    ]

    if score:
        lines.extend(
            [
                f"- Pontuação de saúde: **{score['score']} / 100**",
                f"- Grau: **{score['grade']}**",
            ]
        )
        if score.get("critical_cap_applied"):
            lines.append("- (Nota limitada a 69 por presença de achado crítico)")

    py_metrics = result.get("python_metrics") or {}
    if any(py_metrics.values()):
        lines.extend(
            [
                "",
                "### Métricas Python (AST)",
                "",
                f"- Funções: {py_metrics.get('functions', 0)}",
                f"- Classes: {py_metrics.get('classes', 0)}",
                f"- Importações: {py_metrics.get('imports', 0)}",
                f"- Maior função (linhas): {py_metrics.get('max_function_lines', 0)}",
                f"- Complexidade ciclomática máxima: {py_metrics.get('max_cyclomatic_complexity', 0)}",
                f"- Funções acima do limite (CC > 10): {py_metrics.get('functions_above_complexity_threshold', 0)}",
            ]
        )

    linters = result.get("linters") or {}
    if linters:
        lines.extend(["", "### Linters Locais", ""])
        for name, lr in linters.items():
            status = "disponível" if lr.get("available") else "indisponível"
            ver = f" ({lr.get('version')})" if lr.get("version") else ""
            lines.append(f"- {name}{ver}: {status}")
            if lr.get("error"):
                lines.append(f"  - erro: {lr['error']}")
            if lr.get("output"):
                lines.append(f"  - saída: {lr['output'][:200]}")

    lines.extend(["", "### Por gravidade", ""])

    for level in ("critical", "high", "medium", "low", "info"):
        count = summary["findings_by_severity"].get(level, 0)
        lines.append(f"- {SEVERITY_LABEL[level]}: {count}")

    lines.extend(["", "## Detalhes", ""])
    findings = sorted(
        result["findings"],
        key=lambda item: (
            ORDER.get(item["severity"], 9),
            item["file"],
            item["line"] or 0,
        ),
    )

    if not findings:
        lines.append("Nenhum achado heurístico foi identificado.")

    for item in findings:
        location = item["file"]
        if item["line"]:
            location += f":{item['line']}"
        conf = CONFIDENCE_LABEL.get(str(item.get("confidence", "MEDIUM")), "Média")
        lines.extend(
            [
                f"### [{item['severity'].upper()}] {item['code']} — {item['title']}",
                f"- Local: {location}",
                f"- Confiança: {conf}",
                f"- Observação: {item['message']}",
                "",
            ]
        )

    lines.extend(["## Limitações", ""])
    lines.extend(f"- {limitation}" for limitation in result["limitations"])
    lines.extend(
        [
            "",
            "> Este relatório é um auxílio de triagem, não uma certificação de segurança.",
            "",
        ]
    )
    return "\n".join(lines)


def write_reports(
    result: dict[str, Any],
    output_dir: str | Path,
    config: Any | None = None,
) -> tuple[Path, Path, Path | None]:
    """Write JSON and Markdown reports to a separate output directory.

    Returns (json_path, markdown_path, sarif_path_or_None).
    """
    destination = Path(output_dir).expanduser().resolve()
    destination.mkdir(parents=True, exist_ok=True)

    json_path = destination / "kore-project-doctor-report.json"
    markdown_path = destination / "kore-project-doctor-report.md"
    sarif_path: Path | None = None

    json_path.write_text(
        json.dumps(result, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    markdown_path.write_text(
        render_markdown(result),
        encoding="utf-8",
    )

    want_sarif = False
    if config is not None:
        want_sarif = getattr(config, "sarif", False)
    if want_sarif:
        sarif_path = destination / "kore-project-doctor-report.sarif"
        write_sarif(build_sarif(result), str(sarif_path))

    return json_path, markdown_path, sarif_path
