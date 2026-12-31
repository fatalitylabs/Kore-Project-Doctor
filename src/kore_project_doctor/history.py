"""Histórico de análises em SQLite para baseline e comparação de achados.

Armazena cada execução do scanner em um banco local (fora do projeto analisado)
para permitir comparação entre versões: achados novos, corrigidos e persistentes.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class HistoryDB:
    """Banco SQLite de histórico de execuções do Kore Project Doctor."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path).expanduser().resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project_name TEXT NOT NULL,
                    project_path TEXT NOT NULL,
                    version TEXT NOT NULL,
                    generated_at TEXT NOT NULL,
                    source_files INTEGER NOT NULL,
                    findings_total INTEGER NOT NULL,
                    score INTEGER,
                    grade TEXT,
                    findings_by_severity TEXT NOT NULL,
                    report_path TEXT
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id INTEGER NOT NULL,
                    code TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    file TEXT NOT NULL,
                    line INTEGER,
                    confidence TEXT NOT NULL,
                    message TEXT NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES runs(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
                CREATE INDEX IF NOT EXISTS idx_findings_code_file ON findings(code, file);
                """
            )

    def save_run(self, result: dict[str, Any], report_path: str | None = None) -> int:
        """Salva uma execução e seus achados. Retorna o ID do run."""
        summary = result["summary"]
        score = result.get("score")
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO runs
                    (project_name, project_path, version, generated_at,
                     source_files, findings_total, score, grade,
                     findings_by_severity, report_path)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.get("project", "desconhecido"),
                    str(result.get("project_path", "")),
                    result.get("version", "2.2.0"),
                    result.get("generated_at", datetime.now(timezone.utc).isoformat()),
                    summary.get("source_files", 0),
                    summary.get("findings_total", 0),
                    score["score"] if score else None,
                    score["grade"] if score else None,
                    json.dumps(summary.get("findings_by_severity", {}), ensure_ascii=False),
                    report_path,
                ),
            )
            run_id = cur.lastrowid
            for item in result.get("findings", []):
                conn.execute(
                    """
                    INSERT INTO findings
                        (run_id, code, severity, title, file, line, confidence, message)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        item.get("code", ""),
                        item.get("severity", ""),
                        item.get("title", ""),
                        item.get("file", ""),
                        item.get("line"),
                        item.get("confidence", "MEDIUM"),
                        item.get("message", ""),
                    ),
                )
            conn.commit()
            return run_id

    def get_previous_run(self, project_name: str) -> dict[str, Any] | None:
        """Retorna o run anterior mais recente para um projeto (excluindo o último)."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM runs
                WHERE project_name = ?
                ORDER BY id DESC
                LIMIT 1 OFFSET 1
                """,
                (project_name,),
            ).fetchone()
            if not row:
                return None
            return dict(row)

    def get_findings_for_run(self, run_id: int) -> list[dict[str, Any]]:
        """Retorna todos os achados de um run."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT code, severity, title, file, line, confidence, message
                FROM findings WHERE run_id = ?
                ORDER BY id
                """,
                (run_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def compare_with_previous(
        self, project_name: str, current_findings: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Compara achados atuais com o run anterior.

        Retorna novos, corrigidos e persistentes.
        """
        previous = self.get_previous_run(project_name)
        if previous is None:
            return {
                "has_baseline": False,
                "new": [],
                "fixed": [],
                "persistent": [],
                "previous_run_id": None,
            }

        prev_findings = self.get_findings_for_run(previous["id"])
        prev_keys = self._finding_keys(prev_findings)
        curr_keys = self._finding_keys(current_findings)

        new_keys = curr_keys - prev_keys
        fixed_keys = prev_keys - curr_keys
        persistent_keys = curr_keys & prev_keys

        new_findings = [f for f in current_findings if self._key(f) in new_keys]
        fixed_findings = [f for f in prev_findings if self._key(f) in fixed_keys]
        persistent_findings = [f for f in current_findings if self._key(f) in persistent_keys]

        return {
            "has_baseline": True,
            "previous_run_id": previous["id"],
            "previous_generated_at": previous["generated_at"],
            "new": new_findings,
            "fixed": fixed_findings,
            "persistent": persistent_findings,
        }

    @staticmethod
    def _key(f: dict[str, Any]) -> tuple[str, str, str, int | None]:
        return (str(f.get("code", "")), str(f.get("file", "")), str(f.get("title", "")), f.get("line"))

    @staticmethod
    def _finding_keys(findings: list[dict[str, Any]]) -> set[tuple[str, str, str, int | None]]:
        return {HistoryDB._key(f) for f in findings}

    def list_runs(self, project_name: str | None = None, limit: int = 10) -> list[dict[str, Any]]:
        """Lista runs, opcionalmente filtrados por projeto."""
        with self._connect() as conn:
            if project_name:
                rows = conn.execute(
                    """
                    SELECT * FROM runs WHERE project_name = ?
                    ORDER BY id DESC LIMIT ?
                    """,
                    (project_name, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM runs ORDER BY id DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]
