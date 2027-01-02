"""Read-only static scanner. Never imports or executes project code."""
from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ast_python import analyze_python_ast, python_metrics
from .config import DoctorConfig, load_config
from .history import HistoryDB
from .ignore import IgnoreSet
from .linters import detect_linters, run_linter
from .scoring import compute_score, ProjectScore

# Cache de leitura de arquivos para evitar re-leitura em múltiplas passagens (por execução)


VERSION = "2.0.0"
MAX_FILE_BYTES = 1_000_000
MAX_FILES = 10_000
MAX_TOTAL_BYTES = 100_000_000

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "dist", "build", "target", "vendor", ".next", ".nuxt", "coverage",
}
SOURCE_SUFFIXES = {
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java",
    ".kt", ".kts", ".go", ".rs", ".cs", ".php", ".rb", ".swift",
    ".c", ".h", ".cpp", ".hpp", ".html", ".css", ".scss", ".sh",
    ".ps1", ".sql",
}

# (code, severity, title, confidence, pattern)
PATTERNS = (
    (
        "SEC001",
        "critical",
        "Possível segredo hardcoded",
        "HIGH",
        r"""(?i)(?:api[_-]?key|secret|password|passwd|token|private[_-]?key)\s*[:=]\s*['"][^'"]{8,}['"]""",
    ),
    ("SEC002", "high", "Uso de eval()", "HIGH", r"\beval\s*\("),
    (
        "SEC003",
        "high",
        "Execução de comando potencialmente insegura",
        "HIGH",
        r"(?i)(?:shell\s*=\s*True|os\.system\s*\()",
    ),
    (
        "SEC004",
        "medium",
        "Possível SQL montado por concatenação",
        "MEDIUM",
        r"""(?i)(?:execute|executemany)\s*\([^)]*(?:\+\s*[A-Za-z_]|\bf['"])""",
    ),
    (
        "SEC005",
        "high",
        "Execução dinâmica com variável",
        "MEDIUM",
        r"""(?i)\b(eval|exec|compile)\s*\(\s*[A-Za-z_]""",
    ),
    (
        "JAVA001",
        "high",
        "Execução de comando potencialmente insegura (Java)",
        "MEDIUM",
        r"\b(Runtime\.getRuntime\(\)\.exec|ProcessBuilder)\s*\(",
    ),
    (
        "GO001",
        "high",
        "Execução de comando potencialmente insegura (Go)",
        "MEDIUM",
        r"\bexec\.Command\s*\(",
    ),
    ("BUG001", "low", "Marcador TODO/FIXME/HACK", "MEDIUM", r"\b(?:TODO|FIXME|HACK|XXX)\b"),
    (
        "BUG002",
        "medium",
        "Tratamento de exceção excessivamente amplo",
        "MEDIUM",
        r"\b(?:except\s+(?:Exception|BaseException)\s*:|catch\s*\((?:Exception|Error)\s*\))",
    ),
    ("QLT001", "low", "Arquivo muito extenso", "LOW", r".*"),
    ("QLT002", "low", "Import não utilizado", "MEDIUM", r".*"),
    ("STR001", "low", "README não encontrado", "CONFIRMED", r".*"),
    ("STR002", "low", ".gitignore não encontrado", "CONFIRMED", r".*"),
    ("DEP001", "medium", "package.json inválido", "CONFIRMED", r".*"),
    # SEC009 é tratado por entropia; placeholder para não quebrar o loop de regex
    ("SEC009", "medium", "Possível segredo por entropia", "LOW", r"(?!)"),
)

MANIFESTS = {
    "package.json": "Node.js / JavaScript",
    "pyproject.toml": "Python",
    "requirements.txt": "Python",
    "pipfile": "Python",
    "cargo.toml": "Rust",
    "go.mod": "Go",
    "pom.xml": "Java / JVM",
    "build.gradle": "Java / Kotlin",
    "build.gradle.kts": "Kotlin / Gradle",
    "composer.json": "PHP",
    "gemfile": "Ruby",
}

# Strings longas que não são segredos (falsos positivos conhecidos de entropia)
ENTROPY_WHITELIST = {
    "sha256", "sha1", "md5", "uuid", "guid", "nonce", "salt",
    "access_token", "refresh_token", "session_id", "request_id",
    "correlation_id", "trace_id", "span_id",
}

# Padrões de versão/hash que não são segredos
_VERSION_HASH_RE = re.compile(
    r"^(?:[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$",
    re.IGNORECASE,
)


def _mask_secret(value: str) -> str:
    """Mascara um valor de segredo: 4 primeiros + 4 últimos, *** se curto."""
    if len(value) <= 10:
        return "***"
    return value[:4] + "…" + value[-4:]


def _extract_secret(line: str) -> str | None:
    """Tenta extrair o valor do segredo de uma linha matched por SEC001."""
    m = re.search(r"""['"]([^'"]{8,})['"]""", line)
    if m:
        return m.group(1)
    return None


def _is_likely_secret(value: str) -> bool:
    """Decide se uma string de alta entropia é provavelmente um segredo."""
    low = value.lower()
    for wl in ENTROPY_WHITELIST:
        if wl in low:
            return False
    if _VERSION_HASH_RE.match(value):
        return False
    return True


def _ignored(path: Path, ignore_set: IgnoreSet | None) -> bool:
    if any(part in SKIP_DIRS for part in path.parts):
        return True
    if ignore_set is not None and ignore_set.is_ignored(str(path)):
        return True
    return False


def _read_text(path: Path, cache: dict[str, str | None] | None = None) -> str | None:
    """Read a small UTF-8 source file without following a symlink."""
    try:
        if path.is_symlink() or path.stat().st_size > MAX_FILE_BYTES:
            return None
    except OSError:
        return None
    cache_key = str(path.resolve())
    if cache is not None and cache_key in cache:
        return cache[cache_key]
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        content = None
    if cache is not None:
        cache[cache_key] = content
    return content


def _finding(
    code: str,
    severity: str,
    title: str,
    message: str,
    relative: str,
    line: int | None = None,
    confidence: str = "MEDIUM",
) -> dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "title": title,
        "message": message,
        "file": relative,
        "line": line,
        "confidence": confidence,
    }


def _discover_files(base: Path, ignore_set: IgnoreSet | None) -> list[Path]:
    """Collect project files while enforcing the scanner's file-count limit."""
    files: list[Path] = []
    for path in base.rglob("*"):
        try:
            if path.is_symlink() or not path.is_file():
                continue
            if _ignored(path.relative_to(base), ignore_set):
                continue
            files.append(path)
            if len(files) > MAX_FILES:
                limit = f"{MAX_FILES:,}".replace(",", ".")
                raise ValueError(f"Limite de {limit} arquivos por análise excedido.")
        except OSError:
            continue
    return files


def _cyclomatic_complexity_js_ts(source: str) -> int:
    """Complexidade ciclomática aproximada para JS/TS via regex."""
    complexity = 1
    for _match in re.finditer(
        r"\b(?:if|else if|for|for\s*\(|while|do\s*\{|case\s+|catch\s*\(|\?\s*[^:]|&&|\|\|)\b",
        source,
    ):
        complexity += 1
    return complexity


def _cyclomatic_complexity_java(source: str) -> int:
    """Complexidade ciclomática aproximada para Java via regex."""
    complexity = 1
    for _match in re.finditer(
        r"\b(?:if|else if|for|for\s*\(|while|do\s*\{|case\s+|catch\s*\(|\?\s*[^:]|&&|\|\|)\b",
        source,
    ):
        complexity += 1
    return complexity


def _cyclomatic_complexity_go(source: str) -> int:
    """Complexidade ciclomática aproximada para Go via regex."""
    complexity = 1
    for _match in re.finditer(
        r"\b(?:if|else if|for|for\s*\(|switch|case\s+|&&|\|\|)\b",
        source,
    ):
        complexity += 1
    return complexity


def _js_ts_unused_imports(source: str, relative: str) -> list[dict[str, Any]]:
    """Detecta imports ES6 não utilizados (heurística simples)."""
    findings: list[dict[str, Any]] = []
    import_re = re.compile(r"import\s*\{\s*([^}]+)\s*\}\s*from\s*['\"]([^'\"]+)['\"]")
    for m in import_re.finditer(source):
        imported_names = [n.strip() for n in m.group(1).split(",")]
        source_name = m.group(2)
        for name in imported_names:
            occurrences = len(re.findall(r"\b" + re.escape(name) + r"\b", source))
            if occurrences <= 1:
                findings.append(
                    {
                        "code": "QLT002",
                        "severity": "low",
                        "title": "Import não utilizado (JS/TS)",
                        "message": f"Import '{name}' de '{source_name}' pode não ser utilizado.",
                        "file": relative,
                        "line": None,
                        "confidence": "LOW",
                    }
                )
    return findings


def _build_dependency_graph(files: list[Path], base: Path, cache: dict[str, str | None] | None = None) -> dict[str, list[str]]:
    """Constrói um grafo simples de imports a partir de statements de import/require."""
    graph: dict[str, list[str]] = {}
    import_re = re.compile(
        r"""(?:^\s*import\s+[\w\s,.*{}]+from\s+['"]([^'"]+)['"]|^\s*from\s+['"]([^'"]+)['"]\s+import|^\s*require\s*\(\s*['"]([^'"]+)['"]\s*\))""",
        re.MULTILINE,
    )
    for path in files:
        suffix = path.suffix.lower()
        if suffix not in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            continue
        content = _read_text(path, cache)
        if content is None:
            continue
        rel = path.relative_to(base).as_posix()
        deps: list[str] = []
        for m in import_re.finditer(content):
            dep = m.group(1) or m.group(2) or m.group(3)
            if dep and not dep.startswith("."):
                deps.append(dep)
        if deps:
            graph[rel] = deps
    return graph


def _criticality(files: list[Path], base: Path, graph: dict[str, list[str]]) -> dict[str, int]:
    """Pontuação de criticidade por arquivo baseada em dependentes diretos e transitivos."""
    dependents: dict[str, int] = {f.relative_to(base).as_posix(): 0 for f in files}

    def _add_dependent(target: str) -> None:
        dependents[target] = dependents.get(target, 0) + 1

    for _src, deps in graph.items():
        for dep in deps:
            for f in files:
                rel = f.relative_to(base).as_posix()
                if rel.endswith(dep) or dep.replace("-", "_") in rel:
                    _add_dependent(rel)
                    break

    return dependents


def scan_project(
    root: str | Path,
    config: DoctorConfig | None = None,
    history_db: HistoryDB | None = None,
    run_linters: bool = False,
) -> dict[str, Any]:
    """Analyze a project tree without executing or modifying its files."""
    base = Path(root).expanduser().resolve()
    if not base.exists() or not base.is_dir():
        raise ValueError(f"Diretório inválido: {base}")

    if config is None:
        config = load_config(base)

    ignore_set = IgnoreSet.from_root(base)
    files = _discover_files(base, ignore_set)
    file_cache: dict[str, str | None] = {}
    findings: list[dict[str, Any]] = []
    languages: Counter[str] = Counter()
    source_count = 0
    total_bytes = 0
    total_read_bytes = 0
    unreadable = 0
    skipped_ignored = 0
    py_metrics: dict[str, int] = {
        "functions": 0,
        "classes": 0,
        "imports": 0,
        "max_function_lines": 0,
        "max_cyclomatic_complexity": 0,
        "functions_above_complexity_threshold": 0,
    }

    # Conta arquivos pulados por ignore para cobertura
    for path in base.rglob("*"):
        try:
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(base).as_posix()
            if _ignored(path.relative_to(base), ignore_set):
                skipped_ignored += 1
        except OSError:
            continue

    for path in files:
        relative = path.relative_to(base).as_posix()
        suffix = path.suffix.lower()
        if suffix not in SOURCE_SUFFIXES:
            continue

        languages[suffix.lstrip(".")] += 1
        source_count += 1

        try:
            file_size = path.stat().st_size
        except OSError:
            file_size = 0

        total_bytes += file_size
        if file_size <= MAX_FILE_BYTES:
            total_read_bytes += file_size
            if total_read_bytes > MAX_TOTAL_BYTES:
                raise ValueError("Limite de 100 MB de leitura por análise excedido.")

        content = _read_text(path, file_cache)
        if content is None:
            unreadable += 1
            continue

        lines = content.splitlines()
        for line_number, line in enumerate(lines, start=1):
            for code, severity, title, confidence, pattern in PATTERNS:
                if code == "QLT001":
                    continue  # tratado após a leitura das linhas
                if code in ("STR001", "STR002", "DEP001", "QLT002", "SEC009"):
                    continue  # tratados após a varredura de arquivos ou pelo AST/entropia
                if re.search(pattern, line):
                    message = "Padrão suspeito encontrado. Revise o contexto; isto não confirma uma vulnerabilidade."
                    if code == "SEC001" and config.mask_secrets:
                        secret = _extract_secret(line)
                        if secret:
                            masked = _mask_secret(secret)
                            message = f"Valor mascarado: {masked}. Revise o contexto; isto não confirma uma vulnerabilidade."
                    findings.append(
                        _finding(
                            code,
                            severity,
                            title,
                            message,
                            relative,
                            line_number,
                            confidence,
                        )
                    )

        # Análise AST para Python
        if suffix == ".py":
            ast_findings = analyze_python_ast(content, relative)
            for af in ast_findings:
                findings.append(
                    _finding(
                        af["code"],
                        af["severity"],
                        af["title"],
                        af["message"],
                        af["file"],
                        af["line"],
                        af["confidence"],
                    )
                )
            m = python_metrics(content, relative)
            py_metrics["functions"] += m["functions"]
            py_metrics["classes"] += m["classes"]
            py_metrics["imports"] += m["imports"]
            if m["max_function_lines"] > py_metrics["max_function_lines"]:
                py_metrics["max_function_lines"] = m["max_function_lines"]
            if m["max_cyclomatic_complexity"] > py_metrics["max_cyclomatic_complexity"]:
                py_metrics["max_cyclomatic_complexity"] = m["max_cyclomatic_complexity"]
            py_metrics["functions_above_complexity_threshold"] += m[
                "functions_above_complexity_threshold"
            ]

        # Complexidade ciclomática e imports não utilizados para JS/TS
        if suffix in (".js", ".jsx", ".ts", ".tsx"):
            cc = _cyclomatic_complexity_js_ts(content)
            if cc > py_metrics["max_cyclomatic_complexity"]:
                py_metrics["max_cyclomatic_complexity"] = cc
            js_unused = _js_ts_unused_imports(content, relative)
            for uf in js_unused:
                findings.append(
                    _finding(
                        uf["code"],
                        uf["severity"],
                        uf["title"],
                        uf["message"],
                        uf["file"],
                        uf["line"],
                        uf["confidence"],
                    )
                )

        # Complexidade ciclomática para Java
        if suffix == ".java":
            cc = _cyclomatic_complexity_java(content)
            if cc > py_metrics["max_cyclomatic_complexity"]:
                py_metrics["max_cyclomatic_complexity"] = cc

        # Complexidade ciclomática para Go
        if suffix == ".go":
            cc = _cyclomatic_complexity_go(content)
            if cc > py_metrics["max_cyclomatic_complexity"]:
                py_metrics["max_cyclomatic_complexity"] = cc

        if len(lines) > 1_000:
            findings.append(
                _finding(
                    "QLT001",
                    "low",
                    "Arquivo muito extenso",
                    f"Arquivo com {len(lines)} linhas; avalie dividi-lo em módulos.",
                    relative,
                    None,
                    "LOW",
                )
            )

    root_names = {path.name.lower() for path in files if path.parent == base}
    technologies = sorted(
        {label for name, label in MANIFESTS.items() if name in root_names}
    )

    if not any(name in root_names for name in ("readme.md", "readme", "readme.txt")):
        if not config.is_suppressed("STR001", "README.md"):
            findings.append(
                _finding(
                    "STR001",
                    "low",
                    "README não encontrado",
                    "Adicione documentação inicial com propósito, instalação e uso.",
                    "README.md",
                    None,
                    "CONFIRMED",
                )
            )

    if ".gitignore" not in root_names:
        if not config.is_suppressed("STR002", ".gitignore"):
            findings.append(
                _finding(
                    "STR002",
                    "low",
                    ".gitignore não encontrado",
                    "Considere ignorar ambientes virtuais, dependências e builds.",
                    ".gitignore",
                    None,
                    "CONFIRMED",
                )
            )

    dependency_counts: dict[str, int] = {}
    package = base / "package.json"
    if package.is_file() and not package.is_symlink():
        if config.is_suppressed("DEP001", "package.json"):
            dependency_counts = {}
        else:
            try:
                data = json.loads(package.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("O manifesto precisa ser um objeto JSON.")
                for section in (
                    "dependencies",
                    "devDependencies",
                    "optionalDependencies",
                ):
                    values = data.get(section, {})
                    if isinstance(values, dict):
                        dependency_counts[section] = len(values)
            except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
                findings.append(
                    _finding(
                        "DEP001",
                        "medium",
                        "package.json inválido",
                        "Não foi possível interpretar o manifesto JSON como um objeto válido.",
                        "package.json",
                        None,
                        "CONFIRMED",
                    )
                )

    requirements = base / "requirements.txt"
    if requirements.is_file() and not requirements.is_symlink():
        try:
            dependency_counts["requirements.txt"] = sum(
                1
                for line in requirements.read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines()
                if line.strip() and not line.lstrip().startswith(("#", "-"))
            )
        except OSError:
            pass

    # Lockfiles: contagem de dependências travadas (sem rede, só leitura local)
    lockfiles = {
        "package-lock.json": "npm",
        "poetry.lock": "poetry",
        "Pipfile.lock": "pipenv",
        "Cargo.lock": "cargo",
        "go.sum": "go",
        "Gemfile.lock": "bundler",
    }
    for lock_name, label in lockfiles.items():
        lock_path = base / lock_name
        if lock_path.is_file() and not lock_path.is_symlink():
            try:
                content = lock_path.read_text(encoding="utf-8", errors="replace")
                count = 0
                for line in content.splitlines():
                    stripped = line.strip()
                    if stripped and not stripped.startswith(("#", "{", "}", "[", "]")):
                        if "=" in stripped or stripped.startswith('"') or stripped.startswith("'"):
                            count += 1
                dependency_counts[f"{lock_name} ({label})"] = count
            except OSError:
                pass

    # Grafo de dependências e criticidade (CodeMap)
    graph = _build_dependency_graph(files, base, file_cache)
    dependents = _criticality(files, base, graph)
    for item in findings:
        rel = str(item.get("file", ""))
        item["dependents"] = dependents.get(rel, 0)

    # Aplica supressões de regras individuais já reportadas
    findings = [
        f for f in findings if not config.is_suppressed(str(f["code"]), str(f["file"]))
    ]

    # Detecção de secrets por entropia em strings de código (Python/JS)
    for path in files:
        suffix = path.suffix.lower()
        if suffix not in (".py", ".js", ".jsx", ".ts", ".tsx"):
            continue
        content = _read_text(path, file_cache)
        if content is None:
            continue
        relative = path.relative_to(base).as_posix()
        for line_number, line in enumerate(content.splitlines(), start=1):
            m = re.search(
                r"""(?i)(?:api[_-]?key|secret|password|passwd|token|private[_-]?key)\s*[:=]\s*['"]([^'"]{20,})['"]""",
                line,
            )
            if m:
                secret = m.group(1)
                if _is_likely_secret(secret):
                    ent = _entropy(secret)
                    if ent > 4.5:
                        masked = _mask_secret(secret)
                        findings.append(
                            _finding(
                                "SEC009",
                                "medium",
                                "Possível segredo por entropia",
                                f"Valor mascarado: {masked}. Variável com alta entropia ({ent:.1f}) pode ser um segredo hardcoded.",
                                relative,
                                line_number,
                                "MEDIUM",
                            )
                        )

    severity_counts = Counter(item["severity"] for item in findings)
    score: ProjectScore | None = None
    if config.score:
        score = compute_score(findings)

    # Execução de linters locais (opcional)
    linter_results = {}
    if run_linters:
        detected = detect_linters()
        for name, lr in detected.items():
            if lr.available:
                target = base
                lr_result = run_linter(name, target)
                linter_results[name] = {
                    "available": lr_result.available,
                    "version": lr_result.version,
                    "exit_code": lr_result.exit_code,
                    "output": lr_result.output,
                    "error": lr_result.error,
                }

    resultado = {
        "tool": "Kore Project Doctor",
        "version": VERSION,
        "project": base.name,
        "project_path": str(base),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "files_discovered": len(files),
            "source_files": source_count,
            "source_size_bytes": total_bytes,
            "unreadable_or_oversized": unreadable,
            "skipped_ignored": skipped_ignored,
            "languages_by_file": dict(sorted(languages.items())),
            "technologies": technologies,
            "dependency_counts": dependency_counts,
            "findings_total": len(findings),
            "findings_by_severity": dict(severity_counts),
            "python_metrics": py_metrics,
        },
        "findings": findings,
        "score": score.as_dict() if score else None,
        "dependency_graph": graph,
        "linters": linter_results,
        "limitations": [
            "Análise heurística: resultados precisam de revisão humana.",
            "Não executa código do projeto nem instala dependências.",
            "Não consulta bases online de CVEs.",
            "Arquivos binários, diretórios ignorados e arquivos acima de 1 MB não são analisados.",
            "Achados com segredos mostram o valor mascarado; o valor original nunca é gravado.",
            "Complexidade ciclomática para JS/TS/Java/Go é aproximada (regex).",
        ],
    }

    # Salva no histórico se solicitado
    if history_db is not None:
        try:
            history_db.save_run(resultado)
        except Exception:
            # Não falha a análise por erro no histórico
            pass

    return resultado


def _entropy(text: str) -> float:
    """Entropia de Shannon de uma string."""
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    import math

    return -sum((count / length) * math.log2(count / length) for count in freq.values())
