"""Read-only static scanner. Never imports or executes project code."""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

VERSION = "1.5.1"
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
PATTERNS = (
    (
        "SEC001",
        "critical",
        "Possível segredo hardcoded",
        r"""(?i)(?:api[_-]?key|secret|password|passwd|token|private[_-]?key)\s*[:=]\s*['"][^'"]{8,}['"]""",
    ),
    ("SEC002", "high", "Uso de eval()", r"\beval\s*\("),
    (
        "SEC003",
        "high",
        "Execução de comando potencialmente insegura",
        r"(?i)(?:shell\s*=\s*True|os\.system\s*\()",
    ),
    (
        "SEC004",
        "medium",
        "Possível SQL montado por concatenação",
        r"""(?i)(?:execute|executemany)\s*\([^)]*(?:\+\s*[A-Za-z_] |\bf['"])""".replace(
            "[A-Za-z_] ", "[A-Za-z_]"
        ),
    ),
    ("BUG001", "low", "Marcador TODO/FIXME/HACK", r"\b(?:TODO|FIXME|HACK|XXX)\b"),
    (
        "BUG002",
        "medium",
        "Tratamento de exceção excessivamente amplo",
        r"\bexcept\s+(?:Exception|BaseException)\s*:",
    ),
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


def _ignored(path: Path) -> bool:
    """Return whether any path segment belongs to a known generated directory."""
    return any(part in SKIP_DIRS for part in path.parts)


def _read_text(path: Path) -> str | None:
    """Read a small UTF-8 source file without following a symlink."""
    try:
        if path.is_symlink() or path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _finding(
    code: str,
    severity: str,
    title: str,
    message: str,
    relative: str,
    line: int | None = None,
) -> dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "title": title,
        "message": message,
        "file": relative,
        "line": line,
    }


def _discover_files(base: Path) -> list[Path]:
    """Collect project files while enforcing the scanner's file-count limit."""
    files: list[Path] = []
    for path in base.rglob("*"):
        try:
            if path.is_symlink() or not path.is_file():
                continue
            if _ignored(path.relative_to(base)):
                continue
            files.append(path)
            if len(files) > MAX_FILES:
                limit = f"{MAX_FILES:,}".replace(",", ".")
                raise ValueError(f"Limite de {limit} arquivos por análise excedido.")
        except OSError:
            continue
    return files


def scan_project(root: str | Path) -> dict[str, Any]:
    """Analyze a project tree without executing or modifying its files."""
    base = Path(root).expanduser().resolve()
    if not base.exists() or not base.is_dir():
        raise ValueError(f"Diretório inválido: {base}")

    files = _discover_files(base)
    findings: list[dict[str, Any]] = []
    languages: Counter[str] = Counter()
    source_count = 0
    total_bytes = 0
    total_read_bytes = 0
    unreadable = 0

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

        content = _read_text(path)
        if content is None:
            unreadable += 1
            continue

        lines = content.splitlines()
        for line_number, line in enumerate(lines, start=1):
            for code, severity, title, pattern in PATTERNS:
                if re.search(pattern, line):
                    findings.append(
                        _finding(
                            code,
                            severity,
                            title,
                            "Padrão suspeito encontrado. Revise o contexto; isto não confirma uma vulnerabilidade.",
                            relative,
                            line_number,
                        )
                    )

        if len(lines) > 1_000:
            findings.append(
                _finding(
                    "QLT001",
                    "low",
                    "Arquivo muito extenso",
                    f"Arquivo com {len(lines)} linhas; avalie dividi-lo em módulos.",
                    relative,
                )
            )

    root_names = {path.name.lower() for path in files if path.parent == base}
    technologies = sorted(
        {label for name, label in MANIFESTS.items() if name in root_names}
    )

    if not any(name in root_names for name in ("readme.md", "readme", "readme.txt")):
        findings.append(
            _finding(
                "STR001",
                "low",
                "README não encontrado",
                "Adicione documentação inicial com propósito, instalação e uso.",
                "README.md",
            )
        )

    if ".gitignore" not in root_names:
        findings.append(
            _finding(
                "STR002",
                "low",
                ".gitignore não encontrado",
                "Considere ignorar ambientes virtuais, dependências e builds.",
                ".gitignore",
            )
        )

    dependency_counts: dict[str, int] = {}
    package = base / "package.json"
    if package.is_file() and not package.is_symlink():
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

    severity_counts = Counter(item["severity"] for item in findings)
    return {
        "tool": "Kore Project Doctor",
        "version": VERSION,
        "project": base.name,
        "summary": {
            "files_discovered": len(files),
            "source_files": source_count,
            "source_size_bytes": total_bytes,
            "unreadable_or_oversized": unreadable,
            "languages_by_file": dict(sorted(languages.items())),
            "technologies": technologies,
            "dependency_counts": dependency_counts,
            "findings_total": len(findings),
            "findings_by_severity": dict(severity_counts),
        },
        "findings": findings,
        "limitations": [
            "Análise heurística: resultados precisam de revisão humana.",
            "Não executa código do projeto nem instala dependências.",
            "Não consulta bases online de CVEs.",
            "Arquivos binários, diretórios ignorados e arquivos acima de 1 MB não são analisados.",
        ],
    }
