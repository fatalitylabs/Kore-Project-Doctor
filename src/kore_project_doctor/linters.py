"""Detecção e execução de linters locais como motores opcionais.

Suporta: ruff (Python), eslint (JS/TS), tsc (TypeScript), golangci-lint (Go).
Nunca instala nada; apenas verifica se o executável está disponível no PATH e
executa com argumentos seguros, só de leitura, capturando saída.
"""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class LinterResult:
    name: str
    available: bool
    version: str | None
    output: str | None
    error: str | None
    exit_code: int | None


def _which(name: str) -> str | None:
    return shutil.which(name)


def _run(cmd: list[str], cwd: Path | None = None, timeout: int = 60) -> LinterResult:
    name = cmd[0]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return LinterResult(
            name=name,
            available=True,
            version=None,
            output=proc.stdout.strip() or None,
            error=proc.stderr.strip() or None,
            exit_code=proc.returncode,
        )
    except FileNotFoundError:
        return LinterResult(name=name, available=False, version=None, output=None, error="não encontrado no PATH", exit_code=None)
    except subprocess.TimeoutExpired:
        return LinterResult(name=name, available=True, version=None, output=None, error="timeout", exit_code=None)
    except (OSError, subprocess.SubprocessError) as exc:  # noqa: BLE001
        return LinterResult(name=name, available=True, version=None, output=None, error=str(exc), exit_code=None)


def detect_linters() -> dict[str, LinterResult]:
    """Detecta quais linters locais estão instalados."""
    candidates = {
        "ruff": ["ruff", "--version"],
        "eslint": ["eslint", "--version"],
        "tsc": ["tsc", "--version"],
        "golangci-lint": ["golangci-lint", "--version"],
        "mypy": ["mypy", "--version"],
        "bandit": ["bandit", "--version"],
    }
    results: dict[str, LinterResult] = {}
    for name, cmd in candidates.items():
        path = _which(cmd[0])
        if path is None:
            results[name] = LinterResult(name=name, available=False, version=None, output=None, error="não instalado", exit_code=None)
            continue
        # Tenta obter versão
        version_proc = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=15)
        version = version_proc.stdout.strip() or version_proc.stderr.strip() or None
        results[name] = LinterResult(
            name=name, available=True, version=version, output=None, error=None, exit_code=0
        )
    return results


def run_linter(name: str, target: Path, extra_args: list[str] | None = None) -> LinterResult:
    """Executa um linter disponível em um alvo específico."""
    cmd_map = {
        "ruff": ["ruff", "check", str(target), "--output-format", "json"],
        "eslint": ["eslint", str(target), "-f", "json"],
        "tsc": ["tsc", "--noEmit", str(target)],
        "golangci-lint": ["golangci-lint", "run", str(target)],
        "mypy": ["mypy", str(target), "--output-format", "json"],
        "bandit": ["bandit", str(target), "-f", "json"],
    }
    cmd = cmd_map.get(name)
    if cmd is None:
        return LinterResult(name=name, available=True, version=None, output=None, error=f"linter {name} não suportado para execução direta", exit_code=None)
    if extra_args:
        cmd.extend(extra_args)
    return _run(cmd, cwd=target.parent if target.is_file() else target)


def linters_summary(results: dict[str, LinterResult]) -> str:
    """Gera um resumo textual dos linters disponíveis."""
    lines = ["Linters locais detectados:"]
    available = [r for r in results.values() if r.available]
    if not available:
        lines.append("  Nenhum linter local encontrado no PATH.")
        return "\n".join(lines)
    for r in available:
        ver = f" ({r.version})" if r.version else ""
        lines.append(f"  - {r.name}{ver}")
    return "\n".join(lines)
