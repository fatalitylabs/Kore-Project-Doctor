"""Emissão de relatório no formato SARIF 2.1.0 (Static Analysis Results Interchange).

Compatível com GitHub Code Scanning e outros ingestores SARIF.
Cada regra vira uma `toolingRule` e cada achado um `result`.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

RULE_METADATA = {
    "SEC001": {"name": "hardcoded-secret", "description": "Possível segredo hardcoded", "help": "Mova o valor para variável de ambiente ou cofre de segredos."},
    "SEC002": {"name": "unsafe-eval", "description": "Uso de eval()", "help": "Substitua eval por parser seguro ou tabela de operações permitidas."},
    "SEC003": {"name": "unsafe-command-execution", "description": "Execução de comando potencialmente insegura", "help": "Use lista de argumentos com shell desativado."},
    "SEC004": {"name": "sql-concatenation", "description": "Possível SQL montado por concatenação", "help": "Use consultas parametrizadas com placeholders do driver."},
    "BUG001": {"name": "todo-fixme-hack-marker", "description": "Marcador TODO/FIXME/HACK", "help": "Implemente, abra issue ou remova o marcador."},
    "BUG002": {"name": "broad-exception-catch", "description": "Tratamento de exceção excessivamente amplo", "help": "Capture exceções esperadas e específicas."},
    "QLT001": {"name": "large-file", "description": "Arquivo muito extenso", "help": "Divida o arquivo em módulos coesos."},
    "STR001": {"name": "missing-readme", "description": "README não encontrado", "help": "Adicione documentação inicial."},
    "STR002": {"name": "missing-gitignore", "description": ".gitignore não encontrado", "help": "Adicione .gitignore adequado."},
    "DEP001": {"name": "invalid-package-json", "description": "package.json inválido", "help": "Corrija a sintaxe JSON do manifesto."},
}


def _rule_for(code: str) -> dict[str, Any]:
    meta = RULE_METADATA.get(code, {"name": code.lower(), "description": code, "help": "Revise o contexto antes de alterar."})
    return {
        "id": code,
        "name": meta["name"],
        "shortDescription": {"text": meta["description"]},
        "fullDescription": {"text": meta["description"] + ". Este achado é heurístico e exige revisão humana."},
        "help": {"text": meta["help"]},
        "defaultConfiguration": {"level": SEVERITY_TO_LEVEL.get("medium", "note")},
    }


def build_sarif(result: dict[str, object]) -> dict[str, object]:
    """Converte o resultado do scanner em um documento SARIF 2.1.0."""
    findings = result.get("findings", [])
    summary = result.get("summary", {})
    project = result.get("project", "desconhecido")
    version = result.get("version", "2.0.0")
    tool = result.get("tool", "Kore Project Doctor")

    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    seen_rules: set[str] = set()

    for item in findings:
        code = str(item.get("code", ""))
        if code not in seen_rules:
            rules.append(_rule_for(code))
            seen_rules.add(code)

        level = SEVERITY_TO_LEVEL.get(str(item.get("severity", "info")), "note")
        file_path = str(item.get("file", ""))
        line = item.get("line")
        message = str(item.get("message", ""))
        confidence = str(item.get("confidence", "MEDIUM"))

        result_item: dict[str, Any] = {
            "ruleId": code,
            "level": level,
            "message": {"text": f"[{confidence}] {message}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": file_path},
                        "region": {
                            "startLine": int(line) if line else 1,
                            "startColumn": 1,
                        },
                    }
                }
            ],
            "properties": {
                "confidence": confidence,
                "severity": str(item.get("severity", "info")),
                "title": str(item.get("title", "")),
            },
        }
        results.append(result_item)

    sarif: dict[str, Any] = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-schema/2.1.0-rc.2/draft-schema/sarif-2.1.0-rc.2-2.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool,
                        "version": version,
                        "informationUri": "https://github.com/fatalitylabs/Kore-Project-Doctor",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "project": project,
                    "sourceFiles": summary.get("source_files", 0),
                    "findingsTotal": summary.get("findings_total", 0),
                    "findingsBySeverity": summary.get("findings_by_severity", {}),
                    "generatedAt": datetime.now(timezone.utc).isoformat(),
                },
            }
        ],
    }
    return sarif


def write_sarif(sarif: dict[str, object], path: str) -> None:
    """Escreve o documento SARIF em disco (JSON pretty-print)."""
    import json
    from pathlib import Path

    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sarif, ensure_ascii=False, indent=2), encoding="utf-8")
