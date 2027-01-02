"""Testes para o cache de leitura de arquivos do scanner."""
import tempfile
import unittest
from pathlib import Path

from kore_project_doctor.scanner import scan_project


class CacheTests(unittest.TestCase):
    def test_file_content_cache(self):
        """Leituras repetidas do mesmo projeto devem ser consistentes (cache por execução)."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Teste\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('print("hello")\n', encoding="utf-8")

            result_1 = scan_project(root)
            result_2 = scan_project(root)

            self.assertEqual(result_1["summary"]["source_files"], result_2["summary"]["source_files"])
            self.assertEqual(result_1["summary"]["findings_total"], result_2["summary"]["findings_total"])
            self.assertEqual(result_1["findings"], result_2["findings"])

    def test_cache_does_not_leak_between_projects(self):
        """Um scan não deve reutilizar conteúdo de outro projeto/caminho."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a = root / "a"
            b = root / "b"
            a.mkdir()
            b.mkdir()
            for proj in (a, b):
                (proj / "README.md").write_text("# Teste\n", encoding="utf-8")
                (proj / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (a / "app.py").write_text('eval(user_input)\n', encoding="utf-8")
            (b / "app.py").write_text('print("safe")\n', encoding="utf-8")

            ra = scan_project(a)
            rb = scan_project(b)

            codes_a = {f["code"] for f in ra["findings"]}
            codes_b = {f["code"] for f in rb["findings"]}
            self.assertIn("SEC002", codes_a)
            self.assertNotIn("SEC002", codes_b)


if __name__ == "__main__":
    unittest.main()
