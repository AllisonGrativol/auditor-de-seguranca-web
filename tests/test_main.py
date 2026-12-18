"""Testes do Auditor de Segurança Web — sem rede real (mocks e simulação)."""

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

CAMINHO = Path(__file__).resolve().parents[1] / "src" / "main.py"
spec = importlib.util.spec_from_file_location("auditor_main", CAMINHO)
main_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(main_mod)


def resposta_boa():
    """Resposta fictícia com todos os itens corretos."""
    return {
        "url_final": "https://meusite.com.br/",
        "status": 200,
        "cabecalhos": {
            "strict-transport-security": ["max-age=31536000; includeSubDomains"],
            "content-security-policy": ["default-src 'self'; frame-ancestors 'self'"],
            "x-content-type-options": ["nosniff"],
            "x-frame-options": ["SAMEORIGIN"],
            "referrer-policy": ["strict-origin-when-cross-origin"],
            "permissions-policy": ["camera=(), microphone=()"],
            "set-cookie": ["sessao=abc; Path=/; Secure; HttpOnly; SameSite=Lax"],
        },
        "titulo": "Meu Site",
        "simulado": False,
    }


def checagem(resultado, trecho_nome):
    return next(c for c in resultado["checagens"] if trecho_nome in c["nome"])


class TestValidarUrl(unittest.TestCase):
    def test_url_valida_e_dominio_sem_esquema(self):
        self.assertEqual(main_mod.validar_url("https://meusite.com.br/"),
                         "https://meusite.com.br/")
        self.assertEqual(main_mod.validar_url("meusite.com.br"),
                         "https://meusite.com.br")

    def test_url_invalida(self):
        for ruim in ["", "https://", "ftp://meusite.com.br", "sem ponto",
                     "https://usuario:senha@meusite.com.br/"]:
            with self.assertRaises(ValueError, msg=ruim):
                main_mod.validar_url(ruim)


class TestAuditar(unittest.TestCase):
    def test_resposta_boa_tira_nota_maxima(self):
        resultado = main_mod.auditar(resposta_boa())
        self.assertEqual(resultado["nota"], 100)
        self.assertEqual(resultado["conceito"], "A")
        self.assertEqual(resultado["recomendacoes"], [])

    def test_simulacao_tem_problemas_conhecidos(self):
        resultado = main_mod.auditar(
            main_mod.resposta_simulada("https://exemplo.com.br/"))
        self.assertTrue(resultado["simulado"])
        self.assertEqual(checagem(resultado, "CSP")["status"], "falha")
        self.assertEqual(checagem(resultado, "Anti-clickjacking")["status"], "falha")
        self.assertEqual(checagem(resultado, "CORS")["status"], "atencao")
        self.assertEqual(checagem(resultado, "Cookies")["status"], "atencao")
        self.assertEqual(checagem(resultado, "HSTS")["status"], "ok")
        # 10 HTTPS + 15 HSTS + 0 CSP + 10 XCTO + 0 frame + 10 referrer
        # + 0 permissions + 4 CORS + 2 cookies = 51
        self.assertEqual(resultado["nota"], 51)
        self.assertEqual(resultado["conceito"], "D")
        self.assertTrue(resultado["recomendacoes"])

    def test_http_sem_https_e_csp_fraca(self):
        resposta = resposta_boa()
        resposta["url_final"] = "http://meusite.com.br/"
        resposta["cabecalhos"]["content-security-policy"] = [
            "default-src 'self' 'unsafe-inline'"]
        resultado = main_mod.auditar(resposta)
        self.assertEqual(checagem(resultado, "HTTPS")["status"], "falha")
        self.assertEqual(checagem(resultado, "CSP")["status"], "atencao")

    def test_cors_estrela_com_credenciais_e_falha(self):
        resposta = resposta_boa()
        resposta["cabecalhos"]["access-control-allow-origin"] = ["*"]
        resposta["cabecalhos"]["access-control-allow-credentials"] = ["true"]
        resultado = main_mod.auditar(resposta)
        self.assertEqual(checagem(resultado, "CORS")["status"], "falha")
        self.assertEqual(checagem(resultado, "CORS")["pontos"], 0)

    def test_sem_cookies_e_info_sem_penalidade(self):
        resposta = resposta_boa()
        del resposta["cabecalhos"]["set-cookie"]
        resultado = main_mod.auditar(resposta)
        self.assertEqual(checagem(resultado, "Cookies")["status"], "info")
        self.assertEqual(resultado["nota"], 100)

    def test_titulo_extraido_do_html(self):
        self.assertEqual(
            main_mod._extrair_titulo("<html><title>  Olá &amp; tchau </title>"),
            "Olá & tchau")
        self.assertIsNone(main_mod._extrair_titulo("<html>sem título</html>"))


class TestFormatos(unittest.TestCase):
    def test_json_estruturado(self):
        resultado = main_mod.auditar(
            main_mod.resposta_simulada("https://exemplo.com.br/"))
        dados = json.loads(main_mod.formatar(resultado, "json"))
        self.assertEqual(dados["nota"], 51)
        self.assertTrue(dados["simulado"])
        self.assertEqual(len(dados["checagens"]), 9)

    def test_texto_tem_nota_e_recomendacoes(self):
        texto = main_mod.formatar(
            main_mod.auditar(main_mod.resposta_simulada("https://exemplo.com.br/")),
            "texto")
        self.assertIn("SIMULAÇÃO", texto)
        self.assertIn("Nota de segurança: 51/100", texto)
        self.assertIn("Recomendações:", texto)


class TestCliEticaESimulacao(unittest.TestCase):
    def rodar(self, argv):
        saida, erros = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(saida), \
                contextlib.redirect_stderr(erros):
            codigo = main_mod.main(argv)
        return codigo, saida.getvalue(), erros.getvalue()

    def test_recusa_sem_autorizado_e_sem_terminal(self):
        with mock.patch.object(sys.stdin, "isatty", return_value=False), \
                mock.patch.object(urllib.request, "urlopen") as rede:
            codigo, _, erros = self.rodar(["https://meusite.com.br/"])
        self.assertEqual(codigo, 2)
        self.assertIn("--autorizado", erros)
        rede.assert_not_called()

    def test_simular_nao_usa_rede(self):
        with mock.patch.object(urllib.request, "urlopen") as rede:
            codigo, saida, _ = self.rodar(
                ["https://exemplo.com.br/", "--simular", "--formato", "json"])
        self.assertEqual(codigo, 0)
        rede.assert_not_called()
        self.assertEqual(json.loads(saida)["nota"], 51)

    def test_simular_sem_url_usa_exemplo_ficticio(self):
        codigo, saida, _ = self.rodar(["--simular"])
        self.assertEqual(codigo, 0)
        self.assertIn("exemplo.com.br", saida)

    def test_autorizado_com_rede_mockada(self):
        resposta_falsa = mock.MagicMock()
        resposta_falsa.__enter__.return_value = resposta_falsa
        resposta_falsa.read.return_value = b"<title>Meu Site</title>"
        resposta_falsa.status = 200
        resposta_falsa.geturl.return_value = "https://meusite.com.br/"
        resposta_falsa.headers.items.return_value = [
            ("X-Content-Type-Options", "nosniff")]
        with mock.patch.object(urllib.request, "urlopen",
                               return_value=resposta_falsa) as rede:
            codigo, saida, _ = self.rodar(
                ["https://meusite.com.br/", "--autorizado"])
        self.assertEqual(codigo, 0)
        rede.assert_called_once()
        self.assertIn("Título da página: Meu Site", saida)
        self.assertNotIn("SIMULAÇÃO", saida)

    def test_erro_de_rede_vira_mensagem_clara(self):
        with mock.patch.object(
                urllib.request, "urlopen",
                side_effect=urllib.error.URLError("sem conexão")):
            codigo, _, erros = self.rodar(
                ["https://meusite.com.br/", "--autorizado"])
        self.assertEqual(codigo, 1)
        self.assertIn("não foi possível acessar", erros)

    def test_url_invalida_e_sem_url_retornam_erro(self):
        codigo, _, erros = self.rodar(["ftp://meusite.com.br", "--simular"])
        self.assertEqual(codigo, 2)
        self.assertIn("esquema não suportado", erros)
        codigo, _, erros = self.rodar([])
        self.assertEqual(codigo, 2)
        self.assertIn("--simular", erros)

    def test_saida_salva_relatorio_em_arquivo(self):
        with tempfile.TemporaryDirectory() as tmp:
            destino = Path(tmp) / "relatorio.json"
            codigo, _, _ = self.rodar(
                ["--simular", "--formato", "json", "--saida", str(destino)])
            self.assertEqual(codigo, 0)
            self.assertEqual(json.loads(destino.read_text(encoding="utf-8"))["nota"], 51)

    def test_help_contem_aviso_etico(self):
        ajuda = main_mod.criar_parser().format_help()
        self.assertIn("USO ÉTICO", ajuda)
        self.assertIn("--autorizado", ajuda)
        self.assertIn("--simular", ajuda)


if __name__ == "__main__":
    unittest.main()
