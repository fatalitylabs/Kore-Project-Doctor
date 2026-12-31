"""Pontuação de saúde do projeto: nota A–F baseada em achados por severidade.

Regras (inspiradas no VibeScanner):
- Parte de 100.
- Desconta: crítico 35, alto 20, médio 10, baixo 5.
- Um achado crítico segura a nota no máximo em 69.
- Faixas: A 90–100, B 80–89, C 70–79, D 60–69, F 0–59.
"""
from __future__ import annotations

from dataclasses import dataclass

PENALTIES = {"critical": 35, "high": 20, "medium": 10, "low": 5, "info": 2}


def letter_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


@dataclass
class ProjectScore:
    score: int
    grade: str
    deductions: dict[str, int]
    critical_cap_applied: bool

    def as_dict(self) -> dict[str, object]:
        return {
            "score": self.score,
            "grade": self.grade,
            "deductions": self.deductions,
            "critical_cap_applied": self.critical_cap_applied,
        }


def compute_score(findings: list[dict[str, object]]) -> ProjectScore:
    deductions: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    total = 0
    has_critical = False
    for item in findings:
        sev = str(item.get("severity", "info"))
        if sev not in PENALTIES:
            continue
        count = 1
        if sev == "critical":
            has_critical = True
        deductions[sev] = deductions.get(sev, 0) + PENALTIES[sev] * count
        total += PENALTIES[sev] * count

    score = max(0, 100 - total)
    critical_cap_applied = False
    if has_critical and score > 69:
        score = 69
        critical_cap_applied = True

    return ProjectScore(
        score=score,
        grade=letter_grade(score),
        deductions={k: v for k, v in deductions.items() if v > 0},
        critical_cap_applied=critical_cap_applied,
    )
