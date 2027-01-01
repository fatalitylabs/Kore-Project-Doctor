"""Testes para o banco de histórico SQLite do Kore Project Doctor."""
import json
import os
import tempfile
import unittest
from pathlib import Path

from kore_project_doctor.history import HistoryDB


class HistoryDBTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.db_path = Path(self.tmpdir) / "historico.db"
        self.db = HistoryDB(self.db_path)

    def test_save_run_armazena_resultado(self):
        resultado = {
            "tool": "Kore Project Doctor",
            "version": "2.0.0",
            "project": "projeto-teste",
            "project_path": "/tmp/projeto-teste",
            "generated_at": "2026-12-31T12:00:00+00:00",
            "summary": {
                "source_files": 5,
                "findings_total": 3,
                "findings_by_severity": {"critical": 1, "high": 1, "medium": 1, "low": 0, "info": 0},
            },
            "score": {"score": 45, "grade": "F", "critical_cap_applied": False},
            "findings": [
                {
                    "code": "SEC001",
                    "severity": "critical",
                    "title": "Possível segredo hardcoded",
                    "file": "app.py",
                    "line": 1,
                    "confidence": "HIGH",
                    "message": "Valor mascarado: sk-l…7890. Revise o contexto; isto não confirma uma vulnerabilidade.",
                },
                {
                    "code": "SEC002",
                    "severity": "high",
                    "title": "Uso de eval()",
                    "file": "app.py",
                    "line": 2,
                    "confidence": "HIGH",
                    "message": "Padrão suspeito encontrado. Revise o contexto; isto não confirma uma vulnerabilidade.",
                },
                {
                    "code": "BUG001",
                    "severity": "low",
                    "title": "Marcador TODO/FIXME/HACK",
                    "file": "app.py",
                    "line": 3,
                    "confidence": "MEDIUM",
                    "message": "Padrão suspeito encontrado. Revise o contexto; isto não confirma uma vulnerabilidade.",
                },
            ],
        }

        run_id = self.db.save_run(resultado, report_path="/tmp/relatorio.json")
        self.assertIsInstance(run_id, int)
        self.assertGreater(run_id, 0)

    def test_get_previous_run_retorna_anterior(self):
        # Primeiro run
        resultado1 = {
            "tool": "Kore Project Doctor",
            "version": "2.0.0",
            "project": "projeto-teste",
            "project_path": "/tmp/projeto-teste",
            "generated_at": "2026-12-31T10:00:00+00:00",
            "summary": {
                "source_files": 3,
                "findings_total": 2,
                "findings_by_severity": {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0},
            },
            "score": {"score": 65, "grade": "D", "critical_cap_applied": False},
            "findings": [
                {
                    "code": "SEC002",
                    "severity": "high",
                    "title": "Uso de eval()",
                    "file": "app.py",
                    "line": 1,
                    "confidence": "HIGH",
                    "message": "Padrão suspeito encontrado.",
                },
                {
                    "code": "BUG001",
                    "severity": "low",
                    "title": "Marcador TODO/FIXME/HACK",
                    "file": "app.py",
                    "line": 2,
                    "confidence": "MEDIUM",
                    "message": "Padrão suspeito encontrado.",
                },
            ],
        }
        self.db.save_run(resultado1)

        # Segundo run (mais recente)
        resultado2 = {
            "tool": "Kore Project Doctor",
            "version": "2.0.0",
            "project": "projeto-teste",
            "project_path": "/tmp/projeto-teste",
            "generated_at": "2026-12-31T12:00:00+00:00",
            "summary": {
                "source_files": 3,
                "findings_total": 1,
                "findings_by_severity": {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0},
            },
            "score": {"score": 80, "grade": "B", "critical_cap_applied": False},
            "findings": [
                {
                    "code": "BUG001",
                    "severity": "low",
                    "title": "Marcador TODO/FIXME/HACK",
                    "file": "app.py",
                    "line": 2,
                    "confidence": "MEDIUM",
                    "message": "Padrão suspeito encontrado.",
                },
            ],
        }
        self.db.save_run(resultado2)

        # O anterior deve ser o primeiro run
        anterior = self.db.get_previous_run("projeto-teste")
        self.assertIsNotNone(anterior)
        self.assertEqual(anterior["project_name"], "projeto-teste")
        self.assertEqual(anterior["findings_total"], 2)

    def test_get_findings_for_run(self):
        resultado = {
            "tool": "Kore Project Doctor",
            "version": "2.0.0",
            "project": "projeto-teste",
            "project_path": "/tmp/projeto-teste",
            "generated_at": "2026-12-31T12:00:00+00:00",
            "summary": {
                "source_files": 1,
                "findings_total": 2,
                "findings_by_severity": {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0},
            },
            "score": {"score": 65, "grade": "D", "critical_cap_applied": False},
            "findings": [
                {
                    "code": "SEC002",
                    "severity": "high",
                    "title": "Uso de eval()",
                    "file": "app.py",
                    "line": 1,
                    "confidence": "HIGH",
                    "message": "Padrão suspeito encontrado.",
                },
                {
                    "code": "BUG001",
                    "severity": "low",
                    "title": "Marcador TODO/FIXME/HACK",
                    "file": "app.py",
                    "line": 2,
                    "confidence": "MEDIUM",
                    "message": "Padrão suspeito encontrado.",
                },
            ],
        }
        run_id = self.db.save_run(resultado)
        findings = self.db.get_findings_for_run(run_id)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]["code"], "SEC002")
        self.assertEqual(findings[1]["code"], "BUG001")

    def test_compare_with_previous(self):
        # Primeiro run com achados
        resultado1 = {
            "tool": "Kore Project Doctor",
            "version": "2.0.0",
            "project": "projeto-teste",
            "project_path": "/tmp/projeto-teste",
            "generated_at": "2026-12-31T10:00:00+00:00",
            "summary": {
                "source_files": 3,
                "findings_total": 2,
                "findings_by_severity": {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0},
            },
            "score": {"score": 65, "grade": "D", "critical_cap_applied": False},
            "findings": [
                {
                    "code": "SEC002",
                    "severity": "high",
                    "title": "Uso de eval()",
                    "file": "app.py",
                    "line": 1,
                    "confidence": "HIGH",
                    "message": "Padrão suspeito encontrado.",
                },
                {
                    "code": "BUG001",
                    "severity": "low",
                    "title": "Marcador TODO/FIXME/HACK",
                    "file": "app.py",
                    "line": 2,
                    "confidence": "MEDIUM",
                    "message": "Padrão suspeito encontrado.",
                },
            ],
        }
        self.db.save_run(resultado1)

        # Segundo run - SEC002 corrigido, SEC004 novo, BUG001 persistente
        resultado2 = {
            "tool": "Kore Project Doctor",
            "version": "2.0.0",
            "project": "projeto-teste",
            "project_path": "/tmp/projeto-teste",
            "generated_at": "2026-12-31T12:00:00+00:00",
            "summary": {
                "source_files": 3,
                "findings_total": 2,
                "findings_by_severity": {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0},
            },
            "score": {"score": 65, "grade": "D", "critical_cap_applied": False},
            "findings": [
                {
                    "code": "SEC004",
                    "severity": "medium",
                    "title": "Possível SQL montado por concatenação",
                    "file": "app.py",
                    "line": 5,
                    "confidence": "MEDIUM",
                    "message": "Padrão suspeito encontrado.",
                },
                {
                    "code": "BUG001",
                    "severity": "low",
                    "title": "Marcador TODO/FIXME/HACK",
                    "file": "app.py",
                    "line": 2,
                    "confidence": "MEDIUM",
                    "message": "Padrão suspeito encontrado.",
                },
            ],
        }
        self.db.save_run(resultado2)

        comparacao = self.db.compare_with_previous(
            "projeto-teste",
            resultado2["findings"],
        )
        self.assertTrue(comparacao["has_baseline"])
        self.assertIsNotNone(comparacao["previous_run_id"])
        self.assertEqual(len(comparacao["new"]), 1)
        self.assertEqual(comparacao["new"][0]["code"], "SEC004")
        self.assertEqual(len(comparacao["fixed"]), 1)
        self.assertEqual(comparacao["fixed"][0]["code"], "SEC002")
        self.assertEqual(len(comparacao["persistent"]), 1)
        self.assertEqual(comparacao["persistent"][0]["code"], "BUG001")

    def test_list_runs(self):
        resultado = {
            "tool": "Kore Project Doctor",
            "version": "2.0.0",
            "project": "projeto-teste",
            "project_path": "/tmp/projeto-teste",
            "generated_at": "2026-12-31T12:00:00+00:00",
            "summary": {
                "source_files": 1,
                "findings_total": 1,
                "findings_by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 1, "info": 0},
            },
            "score": {"score": 90, "grade": "A", "critical_cap_applied": False},
            "findings": [
                {
                    "code": "BUG001",
                    "severity": "low",
                    "title": "Marcador TODO/FIXME/HACK",
                    "file": "app.py",
                    "line": 1,
                    "confidence": "MEDIUM",
                    "message": "Padrão suspeito encontrado.",
                },
            ],
        }
        self.db.save_run(resultado)
        self.db.save_run(resultado)

        runs = self.db.list_runs("projeto-teste", limit=5)
        self.assertEqual(len(runs), 2)
        self.assertEqual(runs[0]["project_name"], "projeto-teste")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
