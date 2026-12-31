"""Análise estática baseada em AST para arquivos Python.

Usa apenas a biblioteca padrão (ast). Nunca executa ou importa o código do
projeto alvo; apenas percorre a árvore sintática em busca de padrões.
"""
from __future__ import annotations

import ast
import math
import re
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
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def _entropy(text: str) -> float:
    """Entropia de Shannon de uma string. Valores acima de ~4.5 sugerem segredo/token."""
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


# Strings aleatórias longas com alta entropia que não casam com padrões nomeados
# (chaves de API customizadas, tokens gerados, etc.)
_SECRET_ENTROPY_THRESHOLD = 4.5
_SECRET_MIN_LENGTH = 20
_HEX_OR_BASE64 = re.compile(r"^[A-Za-z0-9+/=_-]{20,}$")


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
            # Nomes importados por escopo (módulo, classe, função)
            self._imported_names: dict[str, list[str]] = {"module": []}
            self._scope_stack: list[str] = ["module"]
            # Nomes usados (atribuídos, chamados, lidos) por escopo
            self._used_names: dict[str, set[str]] = {"module": set()}

        def _current_scope(self) -> str:
            return self._scope_stack[-1]

        def _add_imported(self, name: str) -> None:
            self._imported_names.setdefault(self._current_scope(), []).append(name)

        def _add_used(self, name: str) -> None:
            self._used_names.setdefault(self._current_scope(), set()).add(name)

        def visit_Import(self, node: ast.Import) -> None:
            for alias in node.names:
                name = alias.asname or alias.name.split(".")[0]
                self._add_imported(name)
            self.generic_visit(node)

        def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
            for alias in node.names:
                name = alias.asname or alias.name
                self._add_imported(name)
            self.generic_visit(node)

        def visit_Name(self, node: ast.Name) -> None:
            # Qualquer Name lido conta como uso
            if isinstance(node.ctx, ast.Load):
                self._add_used(node.id)
            self.generic_visit(node)

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self._scope_stack.append(node.name)
            self._imported_names.setdefault(node.name, [])
            self._used_names.setdefault(node.name, set())
            # Argumentos da função são "usados"
            for arg in node.args.args:
                self._add_used(arg.arg)
            for arg in node.args.posonlyargs:
                self._add_used(arg.arg)
            for arg in node.args.kwonlyargs:
                self._add_used(arg.arg)
            if node.args.vararg:
                self._add_used(node.args.vararg.arg)
            if node.args.kwarg:
                self._add_used(node.args.kwarg.arg)
            self.generic_visit(node)
            # Após sair da função, reporta imports não usados dentro dela
            scope = self._scope_stack.pop()
            imported = self._imported_names.get(scope, [])
            used = self._used_names.get(scope, set())
            for name in imported:
                base = name.split(".")[0]
                if base not in used:
                    self.findings.append(
                        {
                            "code": "QLT002",
                            "severity": "low",
                            "title": "Import não utilizado",
                            "message": f"Import '{name}' não é usado dentro da função '{scope}'.",
                            "file": relative,
                            "line": node.lineno,
                            "confidence": "MEDIUM",
                        }
                    )

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self.visit_FunctionDef(node)  # type: ignore[arg-type]

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            self._scope_stack.append(node.name)
            self._imported_names.setdefault(node.name, [])
            self._used_names.setdefault(node.name, set())
            self.generic_visit(node)
            scope = self._scope_stack.pop()
            imported = self._imported_names.get(scope, [])
            used = self._used_names.get(scope, set())
            for name in imported:
                base = name.split(".")[0]
                if base not in used:
                    self.findings.append(
                        {
                            "code": "QLT002",
                            "severity": "low",
                            "title": "Import não utilizado",
                            "message": f"Import '{name}' não é usado dentro da classe '{scope}'.",
                            "file": relative,
                            "line": node.lineno,
                            "confidence": "MEDIUM",
                        }
                    )

        def visit_Call(self, node: ast.Call) -> None:
            # Marca o nome chamado como usado
            if isinstance(node.func, ast.Name):
                self._add_used(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                self._add_used(node.func.attr)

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
                    if isinstance(node.value, ast.Constant) and node.value.value is True:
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
                # Nomes atribuídos são "usados" (evita falso positivo de import não usado)
                if isinstance(target, ast.Name):
                    self._add_used(target.id)
                elif isinstance(target, ast.Tuple):
                    for elt in target.elts:
                        if isinstance(elt, ast.Name):
                            self._add_used(elt.id)
            # Detecção de secrets por entropia em atribuições de string
            for target in node.targets:
                name = ""
                if isinstance(target, ast.Name):
                    name = target.id
                value = _string_value(node.value)
                if value and len(value) >= _SECRET_MIN_LENGTH:
                    ent = _entropy(value)
                    is_hex_b64 = bool(_HEX_OR_BASE64.match(value))
                    low_conf_patterns = re.search(
                        r"(?i)(?:api[_-]?key|secret|password|passwd|token|private[_-]?key)",
                        name,
                    )
                    # Só reporta se a entropia for alta E não for padrão de secret já coberto por SEC001
                    if ent > _SECRET_ENTROPY_THRESHOLD and (is_hex_b64 or low_conf_patterns):
                        if not low_conf_patterns:
                            # Não é um padrão nomeado de secret: confiança baixa
                            confidence = "LOW"
                        else:
                            confidence = "MEDIUM"
                        self.findings.append(
                            {
                                "code": "SEC009",
                                "severity": "medium",
                                "title": "Possível segredo por entropia",
                                "message": f"Variável '{name}' contém string com alta entropia ({ent:.1f}); pode ser um segredo hardcoded.",
                                "file": relative,
                                "line": node.lineno,
                                "confidence": confidence,
                            }
                        )
            self.generic_visit(node)

        def visit_Constant(self, node: ast.Constant) -> None:
            # Detecção de secrets por entropia em strings constantes isoladas
            if isinstance(node.value, str) and len(node.value) >= _SECRET_MIN_LENGTH:
                ent = _entropy(node.value)
                is_hex_b64 = bool(_HEX_OR_BASE64.match(node.value))
                if ent > _SECRET_ENTROPY_THRESHOLD and is_hex_b64:
                    self.findings.append(
                        {
                            "code": "SEC009",
                            "severity": "medium",
                            "title": "Possível segredo por entropia",
                            "message": f"String constante com alta entropia ({ent:.1f}) pode ser um segredo hardcoded.",
                            "file": relative,
                            "line": node.lineno,
                            "confidence": "LOW",
                        }
                    )
            self.generic_visit(node)

    visitor = Visitor()
    visitor.visit(tree)
    # Verifica imports não utilizados no escopo do módulo (não dentro de funções/classes)
    imported_module = visitor._imported_names.get("module", [])
    used_module = visitor._used_names.get("module", set())
    for name in imported_module:
        base = name.split(".")[0]
        if base not in used_module:
            visitor.findings.append(
                {
                    "code": "QLT002",
                    "severity": "low",
                    "title": "Import não utilizado",
                    "message": f"Import '{name}' não é usado no módulo.",
                    "file": relative,
                    "line": 1,
                    "confidence": "MEDIUM",
                }
            )
    findings.extend(visitor.findings)
    return findings


def _cyclomatic_complexity(node: ast.AST) -> int:
    """Calcula a complexidade ciclomática de um nó (função ou módulo)."""
    complexity = 1  # caminho base
    for child in ast.walk(node):
        if isinstance(child, (ast.If, ast.IfExp)):
            complexity += 1
        elif isinstance(child, (ast.For, ast.AsyncFor)):
            complexity += 1
        elif isinstance(child, (ast.While,)):
            complexity += 1
        elif isinstance(child, ast.Try):
            complexity += len(child.handlers)
        elif isinstance(child, ast.BoolOp):
            complexity += len(child.values) - 1
        elif isinstance(child, ast.comprehension):
            complexity += len(child.ifs)
    return complexity


def python_metrics(source: str, relative: str) -> dict[str, Any]:
    """Métricas de arquivo Python a partir do AST, incluindo complexidade ciclomática."""
    metrics: dict[str, Any] = {
        "functions": 0,
        "classes": 0,
        "imports": 0,
        "max_function_lines": 0,
        "max_cyclomatic_complexity": 0,
        "functions_above_complexity_threshold": 0,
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
            self.max_complexity = 0
            self.funcs_above_threshold = 0

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self.functions += 1
            end = getattr(node, "end_lineno", node.lineno)
            length = end - node.lineno + 1
            if length > self.max_func_lines:
                self.max_func_lines = length
            cc = _cyclomatic_complexity(node)
            if cc > self.max_complexity:
                self.max_complexity = cc
            if cc > 10:
                self.funcs_above_threshold += 1
            self.generic_visit(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self.functions += 1
            end = getattr(node, "end_lineno", node.lineno)
            length = end - node.lineno + 1
            if length > self.max_func_lines:
                self.max_func_lines = length
            cc = _cyclomatic_complexity(node)
            if cc > self.max_complexity:
                self.max_complexity = cc
            if cc > 10:
                self.funcs_above_threshold += 1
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
    metrics["max_cyclomatic_complexity"] = mv.max_complexity
    metrics["functions_above_complexity_threshold"] = mv.funcs_above_threshold
    return metrics
