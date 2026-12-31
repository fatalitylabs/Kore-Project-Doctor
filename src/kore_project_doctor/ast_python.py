"""Análise estática baseada em AST para arquivos Python.

Usa apenas a biblioteca padrão (ast). Nunca executa ou importa o código do
projeto alvo; apenas percorre a árvore sintática em busca de padrões.
"""
from __future__ import annotations

import ast
from typing import Any


def _string_value(node: ast.AST) -> str | None:
    """Extrai o valor literal de um nó de string (constante ou concatenação simples)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _is_dangerous_call(node: ast.Call, func_names: set[str]) -> bool:
    """Verifica se o call é para uma das funções perigosas informadas."""
    func = node.func
    if isinstance(func, ast.Name) and func.id in func_names:
        return True
    if isinstance(func, ast.Attribute) and func.attr in func_names:
        return True
    return False


def _has_shell_true(keywords: list[ast.keyword]) -> bool:
    for kw in keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value is True:
            return True
    return False


def analyze_python_ast(source: str, relative: str) -> list[dict[str, Any]]:
    """Retorna achados heurísticos percorrendo o AST do fonte Python."""
    findings: list[dict[str, Any]] = []

    try:
        tree = ast.parse(source, filename=relative)
    except SyntaxError:
        return findings

    class Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.findings: list[dict[str, Any]] = []

        def visit_Call(self, node: ast.Call) -> None:
            # eval / exec / compile com argumento não-literal (variável)
            if _is_dangerous_call(node, {"eval", "exec", "compile"}):
                args = node.args
                if args and not isinstance(args[0], ast.Constant):
                    self.findings.append(
                        {
                            "code": "SEC005",
                            "severity": "high",
                            "title": "Execução dinâmica com variável",
                            "message": f"{node.func.attr if isinstance(node.func, ast.Attribute) else node.func.id} recebe um valor não-literal; pode injetar código.",
                            "file": relative,
                            "line": node.lineno,
                            "confidence": "MEDIUM",
                        }
                    )

            # subprocess com shell=True
            if _is_dangerous_call(node, {"run", "call", "Popen", "check_output", "check_call"}):
                if _has_shell_true(node.keywords):
                    self.findings.append(
                        {
                            "code": "SEC006",
                            "severity": "high",
                            "title": "subprocess com shell=True",
                            "message": "shell=True permite injeção de comando se houver concatenação de entrada do usuário.",
                            "file": relative,
                            "line": node.lineno,
                            "confidence": "HIGH",
                        }
                    )
                # subprocess com comando montado por concatenação ou f-string
                for arg in node.args:
                    if isinstance(arg, (ast.JoinedStr, ast.BinOp)):
                        self.findings.append(
                            {
                                "code": "SEC007",
                                "severity": "high",
                                "title": "Comando de shell montado dinamicamente",
                                "message": "O comando passado ao subprocess é montado por concatenação ou f-string; risque de injeção.",
                                "file": relative,
                                "line": node.lineno,
                                "confidence": "MEDIUM",
                            }
                        )
                        break

            # cursor.execute / executemany com f-string, .format ou concatenação
            if isinstance(node.func, ast.Attribute) and node.func.attr in {
                "execute",
                "executemany",
            }:
                for arg in node.args:
                    if isinstance(arg, (ast.JoinedStr, ast.BinOp)):
                        self.findings.append(
                            {
                                "code": "SEC008",
                                "severity": "high",
                                "title": "SQL montado dinamicamente",
                                "message": "Consulta SQL montada com f-string ou concatenação; use parâmetros vinculados.",
                                "file": relative,
                                "line": node.lineno,
                                "confidence": "HIGH",
                            }
                        )
                    elif isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "format":
                        self.findings.append(
                            {
                                "code": "SEC008",
                                "severity": "high",
                                "title": "SQL montado com .format()",
                                "message": "Consulta SQL montada com .format(); use parâmetros vinculados.",
                                "file": relative,
                                "line": node.lineno,
                                "confidence": "HIGH",
                            }
                        )
                    break

            self.generic_visit(node)

        def visit_Assign(self, node: ast.Assign) -> None:
            # debug = True em arquivos de configuração/settings
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id.lower() == "debug":
                    if isinstance(node.value, ast.Constant) and node.value is True:
                        self.findings.append(
                            {
                                "code": "CFG001",
                                "severity": "medium",
                                "title": "Modo debug ativado",
                                "message": "DEBUG=True expõe stack traces e informações sensíveis em produção.",
                                "file": relative,
                                "line": node.lineno,
                                "confidence": "MEDIUM",
                            }
                        )
            self.generic_visit(node)

    visitor = Visitor()
    visitor.visit(tree)
    findings.extend(visitor.findings)
    return findings


def python_metrics(source: str, relative: str) -> dict[str, Any]:
    """Métricas simples de arquivo Python a partir do AST."""
    metrics: dict[str, Any] = {
        "functions": 0,
        "classes": 0,
        "imports": 0,
        "max_function_lines": 0,
    }

    try:
        tree = ast.parse(source, filename=relative)
    except SyntaxError:
        return metrics

    class MetricVisitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.functions = 0
            self.classes = 0
            self.imports = 0
            self.max_func_lines = 0

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self.functions += 1
            end = getattr(node, "end_lineno", node.lineno)
            length = end - node.lineno + 1
            if length > self.max_func_lines:
                self.max_func_lines = length
            self.generic_visit(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self.functions += 1
            end = getattr(node, "end_lineno", node.lineno)
            length = end - node.lineno + 1
            if length > self.max_func_lines:
                self.max_func_lines = length
            self.generic_visit(node)

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            self.classes += 1
            self.generic_visit(node)

        def visit_Import(self, node: ast.Import) -> None:
            self.imports += 1
            self.generic_visit(node)

        def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
            self.imports += 1
            self.generic_visit(node)

    mv = MetricVisitor()
    mv.visit(tree)
    metrics["functions"] = mv.functions
    metrics["classes"] = mv.classes
    metrics["imports"] = mv.imports
    metrics["max_function_lines"] = mv.max_func_lines
    return metrics
