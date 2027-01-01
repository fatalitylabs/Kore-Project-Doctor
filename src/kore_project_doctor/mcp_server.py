"""Servidor MCP (Model Context Protocol) stdio para o Kore Project Doctor.

Expõe duas ferramentas só de leitura:
- escanear_projeto(pasta) — executa o scanner e retorna nota, resumo e achados mascarados.
- checar_trecho(texto, nome_arquivo?) — confere um trecho de código antes de ser escrito.

Tudo roda localmente, sem rede, sem executar o projeto alvo.
"""
from __future__ import annotations

import json
import sys
from typing import Any

from .config import DoctorConfig, load_config
from .scanner import VERSION, scan_project


def _mask_secret(value: str) -> str:
    if len(value) <= 10:
        return "***"
    return value[:4] + "…" + value[-4:]


def _mask_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Copia achados mascarando valores de segredo (SEC001/SEC009)."""
    masked: list[dict[str, Any]] = []
    for f in findings:
        item = dict(f)
        message = str(item.get("message", ""))
        if item.get("code") in ("SEC001", "SEC009"):
            import re as _re

            m = _re.search(r"Valor mascarado: ([^*…]+)", message)
            if not m:
                m2 = _re.search(r"(['\"])([^'\"]{8,})\1", message)
                if m2:
                    secret = m2.group(2)
                    masked_val = _mask_secret(secret)
                    message = message.replace(secret, masked_val)
        item["message"] = message
        masked.append(item)
    return masked


def escanear_projeto(pasta: str) -> dict[str, Any]:
    """Executa o scanner em uma pasta e retorna resultado só de leitura."""
    from pathlib import Path

    root = Path(pasta).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        return {"erro": f"Diretório inválido: {root}"}

    config = load_config(root)
    result = scan_project(root, config)

    # Não expor caminhos absolutos locais no relatório MCP
    safe_result = dict(result)
    safe_result.pop("project_path", None)
    safe_result["findings"] = _mask_findings(result.get("findings", []))

    resumo = (
        f"Kore Project Doctor v{VERSION} — {result['project']}\n"
        f"Arquivos de código: {result['summary']['source_files']}\n"
        f"Achados: {result['summary']['findings_total']}\n"
        f"Críticos: {result['summary']['findings_by_severity'].get('critical', 0)} | "
        f"Altos: {result['summary']['findings_by_severity'].get('high', 0)} | "
        f"Médios: {result['summary']['findings_by_severity'].get('medium', 0)} | "
        f"Baixos: {result['summary']['findings_by_severity'].get('low', 0)}\n"
    )
    if result.get("score"):
        resumo += f"Pontuação de saúde: {result['score']['score']} / 100 — Grau {result['score']['grade']}\n"

    return {
        "ok": True,
        "resumo": resumo,
        "pontuacao": result.get("score"),
        "achados": safe_result["findings"],
        "total_achados": result["summary"]["findings_total"],
        "por_gravidade": result["summary"]["findings_by_severity"],
        "arquivos_codigo": result["summary"]["source_files"],
        "tecnologias": result["summary"].get("technologies", []),
        "metricas_python": result["summary"].get("python_metrics", {}),
        "limitacoes": result.get("limitations", []),
    }


def checar_trecho(texto: str, nome_arquivo: str | None = None) -> dict[str, Any]:
    """Confere um trecho de código antes de ser escrito, sem abrir arquivo."""
    import tempfile
    from pathlib import Path

    if len(texto) > 200_000:
        return {"erro": "Trecho acima de 200.000 caracteres. Divida em partes menores."}

    # Cria um arquivo temporário para usar o scanner existente
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        nome = nome_arquivo or "trecho.py"
        alvo = tmp_path / nome
        alvo.write_text(texto, encoding="utf-8", errors="replace")

        config = DoctorConfig()  # defaults, sem supressões do projeto
        result = scan_project(tmp_path, config)

    achados = _mask_findings(result.get("findings", []))
    return {
        "ok": True,
        "nome_arquivo": nome_arquivo or "trecho",
        "achados": achados,
        "total_achados": result["summary"]["findings_total"],
        "por_gravidade": result["summary"]["findings_by_severity"],
        "pontuacao": result.get("score"),
    }


def _read_stdin_line() -> str | None:
    line = sys.stdin.readline()
    if not line:
        return None
    return line.strip()


def _write(obj: Any) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _mcp_response(request_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _mcp_error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def run_mcp() -> None:
    """Loop MCP stdio. Lê JSON-RPC do stdin, escreve respostas no stdout."""
    # Capacidades declaradas no initialize
    capabilities = {
        "tools": {
            "listChanged": False,
        }
    }

    while True:
        line = _read_stdin_line()
        if line is None:
            break
        if not line:
            continue

        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue

        if not isinstance(msg, dict):
            continue

        method = msg.get("method")
        request_id = msg.get("id")
        params = msg.get("params") or {}

        if method == "initialize":
            _write(
                _mcp_response(
                    request_id,
                    {
                        "protocolVersion": "2024-11-05",
                        "capabilities": capabilities,
                        "serverInfo": {
                            "name": "kore-project-doctor",
                            "version": VERSION,
                        },
                        "instructions": (
                            "Use escanear_projeto antes de terminar tarefas que mexeram em "
                            "configuração, chaves, tokens ou integrações, e antes de sugerir commit. "
                            "Use checar_trecho para revisar código antes de escrevê-lo. "
                            "Nunca repita valores de segredo; valor_mascarado é representação, não original."
                        ),
                    }
                )
            )
        elif method == "initialized":
            # Notificação, não requer resposta
            continue
        elif method == "tools/list":
            _write(
                _mcp_response(
                    request_id,
                    {
                        "tools": [
                            {
                                "name": "escanear_projeto",
                                "description": "Executa diagnóstico estático só de leitura em uma pasta.",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {
                                        "pasta": {"type": "string", "description": "Caminho da pasta do projeto"}
                                    },
                                    "required": ["pasta"],
                                },
                            },
                            {
                                "name": "checar_trecho",
                                "description": "Confere um trecho de código antes de ser escrito.",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {
                                        "texto": {"type": "string", "description": "Código a ser analisado"},
                                        "nome_arquivo": {
                                            "type": "string",
                                            "description": "Nome opcional do arquivo (extensão define a linguagem)",
                                        },
                                    },
                                    "required": ["texto"],
                                },
                            },
                        ]
                    }
                )
            )
        elif method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            try:
                if name == "escanear_projeto":
                    result = escanear_projeto(args.get("pasta", ""))
                elif name == "checar_trecho":
                    result = checar_trecho(args.get("texto", ""), args.get("nome_arquivo"))
                else:
                    _write(_mcp_error(request_id, -32601, f"Método não encontrado: {name}"))
                    continue
                _write(_mcp_response(request_id, result))
            except Exception as exc:  # noqa: BLE001
                _write(_mcp_error(request_id, -32603, str(exc)))
        else:
            # Métodos não reconhecidos (ping, etc.) — resposta vazia ou erro
            if request_id is not None:
                _write(_mcp_error(request_id, -32601, f"Método não encontrado: {method}"))


if __name__ == "__main__":
    run_mcp()
