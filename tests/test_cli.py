"""Testes de integração CLI do Kore Project Doctor."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kore_project_doctor.cli import main


class CLITests(unittest.TestCase):
    def test_cli_json_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Teste\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('print("ok")\n', encoding="utf-8")

            with patch("sys.argv", ["kore-project-doctor", str(root), "--json-only"]):
                resultado = main()
            self.assertEqual(resultado, 0)

    def test_cli_sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            root = tmp
            (root / "README.md").write_text("# Teste\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('print("ok")\n', encoding="utf-8")
            reports_dir = tmp / "reports"

            with patch("sys.argv", ["kore-project-doctor", str(root), "--sarif", "--output", str(reports_dir)]):
                resultado = main()
            self.assertEqual(resultado, 0)

            sarif_file = reports_dir / "kore-project-doctor-report.sarif"
            self.assertTrue(sarif_file.exists())

            conteudo = json.loads(sarif_file.read_text(encoding="utf-8"))
            self.assertEqual(conteudo["version"], "2.1.0")
            self.assertGreaterEqual(len(conteudo["runs"][0]["results"]), 0)

    def test_cli_fail_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Teste\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('eval(input)\npassword = "sk-live-abcdef1234567890"\n', encoding="utf-8")

            with patch("sys.argv", ["kore-project-doctor", str(root), "--fail-on", "high"]):
                resultado = main()
            self.assertEqual(resultado, 2)

    def test_cli_fail_on_sem_achados_criticos(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Teste\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('print("ok")\n', encoding="utf-8")

            with patch("sys.argv", ["kore-project-doctor", str(root), "--fail-on", "critical"]):
                resultado = main()
            self.assertEqual(resultado, 0)

    def test_cli_no_score(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Teste\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('print("ok")\n', encoding="utf-8")

            with patch("sys.argv", ["kore-project-doctor", str(root), "--no-score"]):
                resultado = main()
            self.assertEqual(resultado, 0)

    def test_cli_historia(self):
        import shutil
        tmp = Path(tempfile.mkdtemp())
        try:
            root = tmp
            (root / "README.md").write_text("# Teste\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('print("ok")\n', encoding="utf-8")
            historico = tmp / "historico.db"

            with patch("sys.argv", ["kore-project-doctor", str(root), "--history", str(historico)]):
                resultado = main()
            self.assertEqual(resultado, 0)
            self.assertTrue(historico.exists())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_cli_linters(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Teste\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('print("ok")\n', encoding="utf-8")

            with patch("sys.argv", ["kore-project-doctor", str(root), "--linters"]):
                resultado = main()
            self.assertEqual(resultado, 0)


if __name__ == "__main__":
    unittest.main()
