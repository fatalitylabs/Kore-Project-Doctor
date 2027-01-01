"""Testes para o grafo de dependências do scanner."""
import tempfile
import unittest
from pathlib import Path
from kore_project_doctor.scanner import scan_project


class DependencyGraphTests(unittest.TestCase):
    def test_dependency_graph(self):
        """Testa que o grafo de dependências é construído corretamente."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Teste\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('import os\nimport json\n', encoding="utf-8")
            result = scan_project(root)
            self.assertIn("dependency_graph", result)
            graph = result["dependency_graph"]
            self.assertIsInstance(graph, dict)

    def test_dependency_graph_empty_project(self):
        """Testa que o grafo de dependências está vazio para projetos sem dependências."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Teste\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            result = scan_project(root)
            self.assertEqual(result["dependency_graph"], {})


if __name__ == "__main__":
    unittest.main()