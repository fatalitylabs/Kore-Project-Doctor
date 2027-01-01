"""Testes para o cache de leitura de arquivos do scanner."""
import tempfile
import unittest
from pathlib import Path
from kore_project_doctor.scanner import scan_project
import kore_project_doctor.scanner as scanner_module


class CacheTests(unittest.TestCase):
    def test_file_content_cache(self):
        """Testa que o cache de leitura de arquivos está funcionando."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Teste\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('print("hello")\n', encoding="utf-8")

            # Primeira leitura
            scan_project(root)
            cache_size_1 = len(scanner_module._file_content_cache)

            # Segunda leitura - deve usar o cache
            scan_project(root)
            cache_size_2 = len(scanner_module._file_content_cache)

            # O cache não deve crescer na segunda leitura
            self.assertEqual(cache_size_1, cache_size_2)
            self.assertGreater(cache_size_1, 0)
