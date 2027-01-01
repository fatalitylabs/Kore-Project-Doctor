"""Testes para os linters locais do Kore Project Doctor."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kore_project_doctor.linters import detect_linters, run_linter, linters_summary


class LintersTests(unittest.TestCase):
    def test_detect_linters_retorna_dict(self):
        resultado = detect_linters()
        self.assertIsInstance(resultado, dict)
        # Deve conter pelo menos as chaves conhecidas
        for nome in ["ruff", "eslint", "tsc", "golangci-lint", "mypy", "bandit"]:
            self.assertIn(nome, resultado)

    def test_detect_linters_retorna_objetos_validos(self):
        resultado = detect_linters()
        for nome, lr in resultado.items():
            self.assertIsInstance(lr.name, str)
            self.assertIsInstance(lr.available, bool)
            self.assertIsInstance(lr.exit_code, (int, type(None)))

    def test_run_linter_nao_instalado(self):
        resultado = run_linter("ruff", Path(tempfile.mkdtemp()))
        # ruff provavelmente não está instalado neste ambiente
        self.assertFalse(lr_disponivel := resultado.available)
        self.assertIsNotNone(resultado.error)

    def test_linters_summary_retorna_texto(self):
        from kore_project_doctor.linters import LinterResult
        resultados = {
            "ruff": LinterResult(name="ruff", available=True, version="0.1.0", output=None, error=None, exit_code=0),
        }
        texto = linters_summary(resultados)
        self.assertIn("Linters locais detectados", texto)
        self.assertIn("ruff", texto)

    def test_linters_summary_sem_linters(self):
        from kore_project_doctor.linters import LinterResult
        resultados = {
            "ruff": LinterResult(name="ruff", available=False, version=None, output=None, error="não instalado", exit_code=None),
        }
        texto = linters_summary(resultados)
        self.assertIn("Nenhum linter local encontrado", texto)

    def test_run_linter_retorna_estrutura_valida(self):
        # Criar um arquivo temporário para não falhar por caminho inexistente
        with tempfile.TemporaryDirectory() as tmp:
            resultado = run_linter("ruff", Path(tmp))
            # Se ruff não estiver instalado, deve retornar available=False
            self.assertIsInstance(resultado.available, bool)
            self.assertIsInstance(resultado.exit_code, (int, type(None)))


if __name__ == "__main__":
    unittest.main()
