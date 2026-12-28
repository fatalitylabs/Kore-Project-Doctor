"""Read-only static scanner. Never imports or executes project code."""
from __future__ import annotations
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

SKIP_DIRS = {".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build", "target", "vendor", ".next", ".nuxt", "coverage"}
SOURCE_SUFFIXES = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".kt", ".kts", ".go", ".rs", ".cs", ".php", ".rb", ".swift", ".c", ".h", ".cpp", ".hpp", ".html", ".css", ".scss", ".sh", ".ps1", ".sql"}
VERSION = "1.5.1"
MAX_FILE_BYTES = 1_000_000
MAX_FILES = 10_000
MAX_TOTAL_BYTES = 100_000_000
PATTERNS = [
    ("SEC001", "critical", "Possível segredo hardcoded", r"""(?i)(?:api[_-]?key|secret|password|passwd|token|private[_-]?key)\s*[:=]\s*['"][^'"]{8,}['"]"""),
    ("SEC002", "high", "Uso de eval()", r"\beval\s*\("),
    ("SEC003", "high", "Execução de comando potencialmente insegura", r"(?i)(?:shell\s*=\s*True|os\.system\s*\()"),
    ("SEC004", "medium", "Possível SQL montado por concatenação", r"""(?i)(?:execute|executemany)\s*\([^)]*(?:\+\s*[A-Za-z_]|\bf['"])"""),
    ("BUG001", "low", "Marcador TODO/FIXME/HACK", r"\b(?:TODO|FIXME|HACK|XXX)\b"),
    ("BUG002", "medium", "Tratamento de exceção excessivamente amplo", r"\bexcept\s+(?:Exception|BaseException)\s*:"),
]

def _ignored(path: Path) -> bool:
    return any(part in SKIP_DIRS for part in path.parts)

def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

def _finding(code: str, severity: str, title: str, message: str, relative: str, line: int | None = None) -> dict[str, Any]:
    return {"code": code, "severity": severity, "title": title, "message": message, "file": relative, "line": line}

def scan_project(root: str | Path) -> dict[str, Any]:
    base = Path(root).expanduser().resolve()
    if not base.exists() or not base.is_dir():
        raise ValueError(f"Diretório inválido: {base}")
    files = []
    for path in base.rglob("*"):
        try:
            if not path.is_symlink() and path.is_file() and not _ignored(path.relative_to(base)):
                files.append(path)
                if len(files) > MAX_FILES:
                    raise ValueError(f"Limite de {MAX_FILES:,} arquivos por análise excedido.".replace(",", "."))
        except OSError:
            continue
    findings, languages = [], Counter()
    source_count = total_bytes = total_read_bytes = unreadable = 0
    for path in files:
        rel, suffix = path.relative_to(base).as_posix(), path.suffix.lower()
        if suffix not in SOURCE_SUFFIXES:
            continue
        languages[suffix.lstrip(".")] += 1
        source_count += 1
        try:
            file_size = path.stat().st_size
            total_bytes += file_size
        except OSError:
            file_size = 0
        if file_size <= MAX_FILE_BYTES:
            total_read_bytes += file_size
            if total_read_bytes > MAX_TOTAL_BYTES:
                raise ValueError("Limite de 100 MB de leitura por análise excedido.")
        content = _read_text(path)
        if content is None:
            unreadable += 1
            continue
        lines = content.splitlines()
        for line_no, line in enumerate(lines, 1):
            for code, severity, title, pattern in PATTERNS:
                if re.search(pattern, line):
                    findings.append(_finding(code, severity, title, "Padrão suspeito encontrado. Revise o contexto; isto não confirma uma vulnerabilidade.", rel, line_no))
        if len(lines) > 1000:
            findings.append(_finding("QLT001", "low", "Arquivo muito extenso", f"Arquivo com {len(lines)} linhas; avalie dividi-lo em módulos.", rel))
    root_names = {p.name.lower() for p in files if p.parent == base}
    manifests = {"package.json": "Node.js / JavaScript", "pyproject.toml": "Python", "requirements.txt": "Python", "pipfile": "Python", "cargo.toml": "Rust", "go.mod": "Go", "pom.xml": "Java / JVM", "build.gradle": "Java / Kotlin", "build.gradle.kts": "Kotlin / Gradle", "composer.json": "PHP", "gemfile": "Ruby"}
    technologies = sorted({label for name, label in manifests.items() if name in root_names})
    if not any(n in root_names for n in ("readme.md", "readme", "readme.txt")):
        findings.append(_finding("STR001", "low", "README não encontrado", "Adicione documentação inicial com propósito, instalação e uso.", "README.md"))
    if ".gitignore" not in root_names:
        findings.append(_finding("STR002", "low", ".gitignore não encontrado", "Considere ignorar ambientes virtuais, dependências e builds.", ".gitignore"))
    dependency_counts = {}
    package = base / "package.json"
    if package.is_file() and not package.is_symlink():
        try:
            data = json.loads(package.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("O manifesto precisa ser um objeto JSON.")
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                values = data.get(section, {})
                if isinstance(values, dict):
                    dependency_counts[section] = len(values)
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
            findings.append(_finding("DEP001", "medium", "package.json inválido", "Não foi possível interpretar o manifesto JSON como um objeto válido.", "package.json"))
    req = base / "requirements.txt"
    if req.is_file() and not req.is_symlink():
        try: dependency_counts["requirements.txt"] = sum(1 for line in req.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip() and not line.lstrip().startswith(("#", "-")))
        except OSError: pass
    counts = Counter(item["severity"] for item in findings)
    return {"tool": "Kore Project Doctor", "version": VERSION, "project": base.name, "summary": {"files_discovered": len(files), "source_files": source_count, "source_size_bytes": total_bytes, "unreadable_or_oversized": unreadable, "languages_by_file": dict(sorted(languages.items())), "technologies": technologies, "dependency_counts": dependency_counts, "findings_total": len(findings), "findings_by_severity": dict(counts)}, "findings": findings, "limitations": ["Análise heurística: resultados precisam de revisão humana.", "Não executa código do projeto nem instala dependências.", "Não consulta bases online de CVEs.", "Arquivos binários, diretórios ignorados e arquivos acima de 1 MB não são analisados."]}
