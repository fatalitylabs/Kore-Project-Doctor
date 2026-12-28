"""Report rendering helpers."""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

def render_markdown(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [
        f"# Diagnóstico: {result['project']}", "",
        f"Gerado por **{result['tool']} {result['version']}**.", "",
        "## Resumo", "",
        f"- Arquivos encontrados: {summary['files_discovered']}",
        f"- Arquivos de código: {summary['source_files']}",
        f"- Tecnologias: {', '.join(summary['technologies']) or 'Não identificadas'}",
        f"- Achados: {summary['findings_total']}", "", "### Por gravidade", "",
    ]
    for level in ("critical", "high", "medium", "low", "info"):
        lines.append(f"- {level.capitalize()}: {summary['findings_by_severity'].get(level, 0)}")
    lines += ["", "## Detalhes", ""]
    findings = sorted(result["findings"],
        key=lambda x: (ORDER.get(x["severity"], 9), x["file"], x["line"] or 0))
    if not findings:
        lines.append("Nenhum achado heurístico foi identificado.")
    for item in findings:
        location = item["file"] + (f":{item['line']}" if item["line"] else "")
        lines += [f"### [{item['severity'].upper()}] {item['code']} — {item['title']}",
                  f"- Local: {location}", f"- Observação: {item['message']}", ""]
    lines += ["## Limitações", ""]
    lines.extend(f"- {item}" for item in result["limitations"])
    lines += ["", "> Este relatório é um auxílio de triagem, não uma certificação de segurança.", ""]
    return "\n".join(lines)

def write_reports(result: dict[str, Any], output_dir: str | Path) -> tuple[Path, Path]:
    destination = Path(output_dir).expanduser().resolve()
    destination.mkdir(parents=True, exist_ok=True)
    json_path = destination / "kore-project-doctor-report.json"
    md_path = destination / "kore-project-doctor-report.md"
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(result), encoding="utf-8")
    return json_path, md_path
