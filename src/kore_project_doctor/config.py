"""Carregamento de configuração do Kore Project Doctor (kore-doctor.toml).

Formato suportado (exemplo):

[scan]
exclude = ["node_modules/", "dist/", "*.min.js"]
fail_on = "high"

[[suppress]]
rule = "SEC001"
location = "*/config.py"
reason = "chave de teste intencional"
expires = "2027-06-30"

[report]
sarif = true
score = true
mask_secrets = true
"""
from __future__ import annotations

import copy
import fnmatch
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


DEFAULT_CONFIG: dict[str, Any] = {
    "scan": {
        "exclude": [],
        "fail_on": "high",
    },
    "report": {
        "sarif": False,
        "score": True,
        "mask_secrets": True,
    },
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Suppression:
    rule: str
    location: str
    reason: str
    expires: str | None = None


@dataclass
class DoctorConfig:
    exclude: list[str] = field(default_factory=list)
    fail_on: str = "info"
    sarif: bool = False
    score: bool = True
    mask_secrets: bool = True
    suppressions: list[Suppression] = field(default_factory=list)

    def is_excluded(self, path: str) -> bool:
        for pattern in self.exclude:
            if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(
                Path(path).name, pattern
            ):
                return True
        return False

    def is_suppressed(self, code: str, location: str) -> bool:
        for sup in self.suppressions:
            if sup.rule != code:
                continue
            if not fnmatch.fnmatch(location, sup.location):
                continue
            if sup.expires:
                from datetime import date

                try:
                    if date.fromisoformat(sup.expires) < date.today():
                        continue
                except ValueError:
                    continue
            return True
        return False

    def fail_threshold_met(self, severity: str) -> bool:
        return SEVERITY_ORDER.get(severity, 9) <= SEVERITY_ORDER.get(
            self.fail_on, 9
        )


def load_config(root: Path) -> DoctorConfig:
    """Carrega kore-doctor.toml da raiz do projeto, se existir.

    Retorna config com defaults quando o arquivo está ausente.
    """
    cfg_path = root / "kore-doctor.toml"
    data: dict[str, Any] = copy.deepcopy(DEFAULT_CONFIG)
    if cfg_path.is_file() and not cfg_path.is_symlink():
        try:
            with cfg_path.open("rb") as fh:
                loaded = tomllib.load(fh)
            for section in ("scan", "report"):
                if section in loaded and isinstance(loaded[section], dict):
                    data[section].update(loaded[section])
        except (OSError, tomllib.TOMLDecodeError):
            pass

    scan = data.get("scan", {})
    report = data.get("report", {})

    suppressions: list[Suppression] = []
    for item in data.get("suppress", []) if isinstance(data.get("suppress"), list) else []:
        if not isinstance(item, dict):
            continue
        suppressions.append(
            Suppression(
                rule=str(item.get("rule", "")),
                location=str(item.get("location", "")),
                reason=str(item.get("reason", "")),
                expires=item.get("expires"),
            )
        )

    return DoctorConfig(
        exclude=list(scan.get("exclude", [])),
        fail_on=str(scan.get("fail_on", "info")),
        sarif=bool(report.get("sarif", False)),
        score=bool(report.get("score", True)),
        mask_secrets=bool(report.get("mask_secrets", True)),
        suppressions=suppressions,
    )


def load_config_str(text: str) -> DoctorConfig:
    """Carrega config de uma string TOML (útil em testes)."""
    import io

    data: dict[str, Any] = copy.deepcopy(DEFAULT_CONFIG)
    try:
        loaded = tomllib.load(io.BytesIO(text.encode("utf-8")))
        for section in ("scan", "report"):
            if section in loaded and isinstance(loaded[section], dict):
                data[section].update(loaded[section])
    except tomllib.TOMLDecodeError:
        pass
    scan = data.get("scan", {})
    report = data.get("report", {})
    return DoctorConfig(
        exclude=list(scan.get("exclude", [])),
        fail_on=str(scan.get("fail_on", "info")),
        sarif=bool(report.get("sarif", False)),
        score=bool(report.get("score", True)),
        mask_secrets=bool(report.get("mask_secrets", True)),
    )
