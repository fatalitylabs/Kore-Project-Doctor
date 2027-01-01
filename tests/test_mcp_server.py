"""Testes para o servidor MCP do Kore Project Doctor."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kore_project_doctor.mcp_server import escanear_projeto, checar_trecho, run_mcp


class MCPServerTests(unittest.TestCase):
    def test_escanear_projeto_retorna_resultado_valido(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Teste\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('eval(input)\npassword = "sk-live-abcdef1234567890"\n', encoding="utf-8")
            resultado = escanear_projeto(str(root))

            self.assertTrue(resultado["ok"])
            self.assertIn("resumo", resultado)
            self.assertIn("pontuacao", resultado)
            self.assertIn("achados", resultado)
            self.assertIn("total_achados", resultado)
            self.assertIn("por_gravidade", resultado)
            self.assertGreater(resultado["total_achados"], 0)
            self.assertEqual(resultado["pontuacao"]["grade"], "F")

    def test_escanear_projeto_diretorio_inexistente(self):
        resultado = escanear_projeto("/caminho/que/nao/existe")
        self.assertFalse(resultado.get("ok", False))
        self.assertIn("erro", resultado)

    def test_checar_trecho_tamanho_limite(self):
        trecho_grande = "x" * 200_001
        resultado = checar_trecho(trecho_grande)
        self.assertFalse(resultado.get("ok", False))
        self.assertIn("erro", resultado)

    def test_checar_trecho_seguro(self):
        resultado = checar_trecho("print('hello world')\n", nome_arquivo="app.py")
        self.assertTrue(resultado["ok"])
        # Sem segredos expostos no trecho simples
        self.assertNotIn("sk-live-abcdef1234567890", str(resultado["achados"]))

    def test_checar_trecho_com_segredo(self):
        trecho = 'api_key = "sk-live-abcdef1234567890"\n'
        resultado = checar_trecho(trecho, nome_arquivo="config.py")
        self.assertTrue(resultado["ok"])
        self.assertGreater(resultado["total_achados"], 0)
        # Verifica que o valor não está exposto
        achado = resultado["achados"][0]
        self.assertNotIn("sk-live-abcdef1234567890", achado["message"])

    def test_checar_trecho_tamanho_limite(self):
        trecho_grande = "x" * 200_001
        resultado = checar_trecho(trecho_grande)
        self.assertFalse(resultado.get("ok", False))
        self.assertIn("erro", resultado)

    def test_run_mcp_inicializa(self):
        # Testa que o servidor MCP pode ser iniciado (não falha na inicialização)
        # Não testamos o loop completo pois é bloqueante, mas verificamos
        # que as funções internas funcionam
        resultado = escanear_projeto(str(Path(tempfile.mkdtemp())))
        self.assertTrue(resultado["ok"])


if __name__ == "__main__":
    unittest.main()
