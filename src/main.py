#!/usr/bin/env python3
"""Auditor de Segurança Web — ferramenta educacional e defensiva.

Faz UMA requisição GET comum a uma página sua/autorizada e audita o que a
resposta expõe: HTTPS, cabeçalhos de segurança (HSTS, CSP,
X-Content-Type-Options, anti-clickjacking, Referrer-Policy,
Permissions-Policy), CORS, flags dos cookies e título da página. Gera uma
nota de 0 a 100 com recomendações em português.

USO ÉTICO OBRIGATÓRIO: use somente em sites seus ou com autorização expressa
e documentada do responsável. Por isso, qualquer requisição real exige a
flag ``--autorizado`` (ou confirmação interativa digitando AUTORIZADO).
O modo ``--simular`` não usa rede: audita uma resposta fictícia local.
Nada de exploração, força bruta, bypass ou coleta de credenciais — é só a
leitura dos cabeçalhos de uma resposta normal.

Somente biblioteca padrão do Python 3.10+. Nenhuma dependência externa.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

AVISO_ETICO = (
    "USO ÉTICO: esta ferramenta é educacional e defensiva. Use SOMENTE em "
    "sites seus ou com autorização expressa e documentada do responsável. "
    "Não audite sites de terceiros sem permissão."
)

URL_SIMULACAO_PADRAO = "https://exemplo.com.br/"
LIMITE_CORPO_BYTES = 256 * 1024  # só precisamos do <title>; não baixar tudo


def validar_url(url: str) -> str:
    """Normaliza e valida a URL. Levanta ValueError se for inválida.

    Aceita colar só o domínio (assume https://). Rejeita esquemas que não
    sejam http/https e URLs com usuário/senha embutidos (credencial não
    deve ir para a linha de comando nem para o relatório).
    """
    texto = url.strip()
    if not texto or any(c.isspace() for c in texto):
        raise ValueError(f"URL inválida: {url!r}. Exemplo válido: https://meusite.com.br/")
    if "://" not in texto:
        texto = "https://" + texto
    partes = urllib.parse.urlparse(texto)
    if partes.scheme not in ("http", "https"):
        raise ValueError(
            f"esquema não suportado: {partes.scheme!r}. Use http:// ou https://."
        )
    if partes.username or partes.password:
        raise ValueError(
            "URL com usuário/senha embutidos não é aceita; remova as "
            "credenciais da URL (esta ferramenta não envia credenciais)."
        )
    if not partes.hostname or "." not in partes.hostname and partes.hostname != "localhost":
        raise ValueError(f"URL inválida: {url!r}. Exemplo válido: https://meusite.com.br/")
    return texto


def _cabecalhos_para_dict(pares) -> dict[str, list[str]]:
    """Converte pares (nome, valor) em dict com nomes em minúsculas."""
    resultado: dict[str, list[str]] = {}
    for nome, valor in pares:
        resultado.setdefault(nome.lower(), []).append(valor.strip())
    return resultado


def _extrair_titulo(corpo: str) -> str | None:
    """Extrai o <title> do HTML, se houver (só para identificar a página)."""
    achado = re.search(r"<title[^>]*>(.*?)</title>", corpo, re.IGNORECASE | re.DOTALL)
    if not achado:
        return None
    titulo = html.unescape(re.sub(r"\s+", " ", achado.group(1))).strip()
    return titulo or None


def buscar_real(url: str, timeout: float = 10.0) -> dict:
    """Faz um GET comum e devolve status, cabeçalhos, cookies e título.

    Respostas de erro HTTP (404, 500...) também são auditáveis — os
    cabeçalhos delas importam. Erro de rede vira RuntimeError em português.
    """
    requisicao = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "auditor-de-seguranca-web (educacional)"},
    )
    try:
        with urllib.request.urlopen(requisicao, timeout=timeout) as resposta:
            corpo = resposta.read(LIMITE_CORPO_BYTES).decode("utf-8", "ignore")
            return {
                "url_final": resposta.geturl(),
                "status": resposta.status,
                "cabecalhos": _cabecalhos_para_dict(resposta.headers.items()),
                "titulo": _extrair_titulo(corpo),
                "simulado": False,
            }
    except urllib.error.HTTPError as erro:
        # A página respondeu (com erro): ainda dá para auditar os cabeçalhos.
        corpo = erro.read(LIMITE_CORPO_BYTES).decode("utf-8", "ignore") if erro.fp else ""
        return {
            "url_final": erro.geturl() or url,
            "status": erro.code,
            "cabecalhos": _cabecalhos_para_dict(erro.headers.items()) if erro.headers else {},
            "titulo": _extrair_titulo(corpo),
            "simulado": False,
        }
    except (urllib.error.URLError, TimeoutError, OSError) as erro:
        raise RuntimeError(
            f"não foi possível acessar {url}: {erro}. Verifique a URL, sua "
            "conexão e se o site está no ar."
        ) from erro


def resposta_simulada(url: str) -> dict:
    """Resposta fictícia local (sem rede), com acertos e problemas de propósito.

    Serve para estudar o relatório: alguns cabeçalhos presentes, outros
    faltando, CORS permissivo e cookies com flags incompletas.
    """
    return {
        "url_final": url,
        "status": 200,
        "cabecalhos": {
            "content-type": ["text/html; charset=utf-8"],
            "strict-transport-security": ["max-age=31536000; includeSubDomains"],
            "x-content-type-options": ["nosniff"],
            "referrer-policy": ["strict-origin-when-cross-origin"],
            "access-control-allow-origin": ["*"],
            "set-cookie": [
                "sessao_ficticia=valor-de-exemplo; Path=/; HttpOnly",
                "preferencia=claro; Path=/; Secure; SameSite=Lax",
            ],
            # Ausentes de propósito: Content-Security-Policy,
            # X-Frame-Options/frame-ancestors e Permissions-Policy.
        },
        "titulo": "Site Fictício de Exemplo",
        "simulado": True,
    }


def _primeiro(cabecalhos: dict, nome: str) -> str | None:
    valores = cabecalhos.get(nome)
    return valores[0] if valores else None


def _checagem(nome, status, detalhe, recomendacao, pontos, maximo):
    return {
        "nome": nome,
        "status": status,  # ok | atencao | falha | info
        "detalhe": detalhe,
        "recomendacao": recomendacao,
        "pontos": pontos,
        "maximo": maximo,
    }


def auditar(resposta: dict) -> dict:
    """Aplica as regras de auditoria e calcula a nota (0–100)."""
    cab = resposta["cabecalhos"]
    esquema = urllib.parse.urlparse(resposta["url_final"]).scheme
    checagens = []

    # 1) HTTPS (10)
    if esquema == "https":
        checagens.append(_checagem(
            "HTTPS", "ok", "A página foi servida via HTTPS.", None, 10, 10))
    else:
        checagens.append(_checagem(
            "HTTPS", "falha", f"A página foi servida via {esquema.upper()}, sem criptografia.",
            "Sirva o site via HTTPS com certificado válido e redirecione o HTTP.",
            0, 10))

    # 2) HSTS (15)
    hsts = _primeiro(cab, "strict-transport-security")
    if hsts:
        achado = re.search(r"max-age\s*=\s*(\d+)", hsts)
        max_age = int(achado.group(1)) if achado else 0
        if max_age >= 15552000:  # 180 dias, mínimo recomendado comum
            checagens.append(_checagem(
                "HSTS (Strict-Transport-Security)", "ok",
                f"Presente com max-age={max_age}.", None, 15, 15))
        else:
            checagens.append(_checagem(
                "HSTS (Strict-Transport-Security)", "atencao",
                f"Presente, mas max-age={max_age} é curto.",
                "Use max-age de pelo menos 15552000 (180 dias), ex.: "
                "Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                8, 15))
    else:
        checagens.append(_checagem(
            "HSTS (Strict-Transport-Security)", "falha", "Cabeçalho ausente.",
            "Adicione: Strict-Transport-Security: max-age=31536000; includeSubDomains "
            "(só depois de garantir que todo o site funciona em HTTPS).", 0, 15))

    # 3) Content-Security-Policy (20)
    csp = _primeiro(cab, "content-security-policy")
    if csp:
        fracas = [t for t in ("'unsafe-inline'", "'unsafe-eval'") if t in csp]
        if fracas:
            checagens.append(_checagem(
                "Content-Security-Policy (CSP)", "atencao",
                f"Presente, mas usa {', '.join(fracas)}, que enfraquece a proteção contra XSS.",
                "Remova 'unsafe-inline'/'unsafe-eval' usando nonces ou hashes nos scripts.",
                12, 20))
        else:
            checagens.append(_checagem(
                "Content-Security-Policy (CSP)", "ok", "Presente sem diretivas fracas óbvias.",
                None, 20, 20))
    else:
        checagens.append(_checagem(
            "Content-Security-Policy (CSP)", "falha", "Cabeçalho ausente.",
            "Adicione uma CSP restritiva, ex.: Content-Security-Policy: default-src 'self' "
            "(teste em modo report-only antes de bloquear).", 0, 20))

    # 4) X-Content-Type-Options (10)
    xcto = (_primeiro(cab, "x-content-type-options") or "").lower()
    if xcto == "nosniff":
        checagens.append(_checagem(
            "X-Content-Type-Options", "ok", "Presente com 'nosniff'.", None, 10, 10))
    else:
        checagens.append(_checagem(
            "X-Content-Type-Options", "falha",
            "Ausente ou diferente de 'nosniff'.",
            "Adicione: X-Content-Type-Options: nosniff.", 0, 10))

    # 5) Anti-clickjacking (10): X-Frame-Options ou frame-ancestors na CSP
    xfo = (_primeiro(cab, "x-frame-options") or "").upper()
    if xfo in ("DENY", "SAMEORIGIN") or (csp and "frame-ancestors" in csp):
        origem = f"X-Frame-Options: {xfo}" if xfo else "frame-ancestors na CSP"
        checagens.append(_checagem(
            "Anti-clickjacking", "ok", f"Proteção presente ({origem}).", None, 10, 10))
    else:
        checagens.append(_checagem(
            "Anti-clickjacking", "falha",
            "Sem X-Frame-Options válido e sem frame-ancestors na CSP.",
            "Adicione X-Frame-Options: SAMEORIGIN (ou frame-ancestors 'self' na CSP) "
            "para impedir que seu site seja embutido em iframe de terceiros.", 0, 10))

    # 6) Referrer-Policy (10)
    referrer = (_primeiro(cab, "referrer-policy") or "").lower()
    boas = {"no-referrer", "same-origin", "strict-origin",
            "strict-origin-when-cross-origin", "origin-when-cross-origin"}
    if referrer in boas:
        checagens.append(_checagem(
            "Referrer-Policy", "ok", f"Presente: {referrer}.", None, 10, 10))
    elif referrer:
        checagens.append(_checagem(
            "Referrer-Policy", "atencao", f"Presente, mas permissiva: {referrer}.",
            "Prefira strict-origin-when-cross-origin ou same-origin.", 5, 10))
    else:
        checagens.append(_checagem(
            "Referrer-Policy", "falha", "Cabeçalho ausente.",
            "Adicione: Referrer-Policy: strict-origin-when-cross-origin.", 0, 10))

    # 7) Permissions-Policy (5)
    if _primeiro(cab, "permissions-policy"):
        checagens.append(_checagem(
            "Permissions-Policy", "ok", "Presente.", None, 5, 5))
    else:
        checagens.append(_checagem(
            "Permissions-Policy", "falha", "Cabeçalho ausente.",
            "Adicione, ex.: Permissions-Policy: camera=(), microphone=(), geolocation=() "
            "para desligar recursos que o site não usa.", 0, 5))

    # 8) CORS (10)
    acao = _primeiro(cab, "access-control-allow-origin")
    credenciais = (_primeiro(cab, "access-control-allow-credentials") or "").lower() == "true"
    if acao == "*" and credenciais:
        checagens.append(_checagem(
            "CORS", "falha",
            "Access-Control-Allow-Origin: * junto com Allow-Credentials: true.",
            "Nunca combine origem '*' com credenciais; liste as origens confiáveis uma a uma.",
            0, 10))
    elif acao == "*":
        checagens.append(_checagem(
            "CORS", "atencao",
            "Access-Control-Allow-Origin: * — qualquer site pode ler esta resposta no navegador.",
            "Se a página não é uma API pública, restrinja às suas próprias origens.",
            4, 10))
    elif acao:
        checagens.append(_checagem(
            "CORS", "ok", f"Origem permitida restrita: {acao}.", None, 10, 10))
    else:
        checagens.append(_checagem(
            "CORS", "ok", "Sem cabeçalho CORS permissivo (padrão do navegador vale).",
            None, 10, 10))

    # 9) Cookies (10): Secure, HttpOnly e SameSite em cada Set-Cookie
    cookies = cab.get("set-cookie", [])
    if not cookies:
        checagens.append(_checagem(
            "Cookies", "info", "A resposta não definiu cookies.", None, 10, 10))
    else:
        problemas = []
        for cookie in cookies:
            nome_cookie = cookie.split("=", 1)[0].strip()
            minusculo = cookie.lower()
            faltando = [flag for flag in ("secure", "httponly", "samesite")
                        if flag not in minusculo]
            if faltando:
                problemas.append(f"{nome_cookie}: falta {', '.join(faltando)}")
        if not problemas:
            checagens.append(_checagem(
                "Cookies", "ok",
                f"{len(cookies)} cookie(s) com Secure, HttpOnly e SameSite.",
                None, 10, 10))
        else:
            pontos = max(0, 10 - 4 * len(problemas))
            checagens.append(_checagem(
                "Cookies", "atencao" if pontos else "falha",
                "; ".join(problemas) + ".",
                "Defina cookies com Secure (só HTTPS), HttpOnly (sem acesso via "
                "JavaScript) e SameSite=Lax ou Strict.", pontos, 10))

    nota = sum(c["pontos"] for c in checagens)
    conceito = ("A" if nota >= 90 else "B" if nota >= 75 else
                "C" if nota >= 60 else "D" if nota >= 40 else "F")
    return {
        "url": resposta["url_final"],
        "status_http": resposta["status"],
        "titulo": resposta["titulo"],
        "simulado": resposta["simulado"],
        "nota": nota,
        "conceito": conceito,
        "checagens": checagens,
        "recomendacoes": [c["recomendacao"] for c in checagens if c["recomendacao"]],
    }


_SIMBOLOS = {"ok": "✅", "atencao": "⚠️ ", "falha": "❌", "info": "ℹ️ "}


def formatar(resultado: dict, formato: str) -> str:
    """Formata o relatório em texto legível ou JSON."""
    if formato == "json":
        return json.dumps(resultado, ensure_ascii=False, indent=2)
    linhas = []
    if resultado["simulado"]:
        linhas.append("[SIMULAÇÃO — resposta fictícia local, nenhuma requisição foi feita]")
    linhas.append(f"URL auditada: {resultado['url']}")
    linhas.append(f"Status HTTP: {resultado['status_http']}")
    if resultado["titulo"]:
        linhas.append(f"Título da página: {resultado['titulo']}")
    linhas.append(f"Nota de segurança: {resultado['nota']}/100 (conceito {resultado['conceito']})")
    linhas.append("")
    linhas.append("Checagens:")
    for c in resultado["checagens"]:
        linhas.append(
            f"  {_SIMBOLOS[c['status']]} {c['nome']} ({c['pontos']}/{c['maximo']}): {c['detalhe']}"
        )
    if resultado["recomendacoes"]:
        linhas.append("")
        linhas.append("Recomendações:")
        for i, recomendacao in enumerate(resultado["recomendacoes"], 1):
            linhas.append(f"  {i}. {recomendacao}")
    else:
        linhas.append("")
        linhas.append("Nenhuma recomendação: todos os itens checados estão ok.")
    return "\n".join(linhas)


def confirmar_autorizacao() -> bool:
    """Confirmação interativa quando --autorizado não foi passada."""
    print(AVISO_ETICO, file=sys.stderr)
    try:
        resposta = input(
            "Você confirma que é dono deste site ou tem autorização expressa "
            "para auditá-lo? Digite AUTORIZADO para continuar: "
        )
    except EOFError:
        return False
    return resposta.strip().upper() == "AUTORIZADO"


def criar_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auditor-de-seguranca-web",
        description=(
            "Audita cabeçalhos de segurança HTTP, CORS e cookies de um site "
            "seu/autorizado e gera nota com recomendações. Ferramenta "
            "educacional de cibersegurança defensiva."
        ),
        epilog=AVISO_ETICO + " Para estudar sem rede, use --simular.",
    )
    parser.add_argument(
        "url", nargs="?",
        help="URL do site a auditar (ex.: https://meusite.com.br/). "
             "Opcional no modo --simular.",
    )
    parser.add_argument(
        "--autorizado", action="store_true",
        help="confirma que você é dono do site ou tem autorização expressa "
             "(obrigatório para requisição real)",
    )
    parser.add_argument(
        "--simular", "--offline", dest="simular", action="store_true",
        help="modo offline: não usa rede, audita uma resposta fictícia local "
             "para demonstração/estudo",
    )
    parser.add_argument(
        "--formato", choices=["texto", "json"], default="texto",
        help="formato da saída (padrão: texto)",
    )
    parser.add_argument(
        "--saida", metavar="ARQUIVO",
        help="salva o relatório neste arquivo, além de imprimir",
    )
    parser.add_argument(
        "--timeout", type=float, default=10.0, metavar="SEGUNDOS",
        help="timeout da requisição real (padrão: 10)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = criar_parser().parse_args(argv)

    if args.url is None and not args.simular:
        print("Erro: informe a URL do site ou use --simular para estudar sem rede.\n"
              "Exemplo: python3 src/main.py https://meusite.com.br/ --autorizado",
              file=sys.stderr)
        return 2

    try:
        url = validar_url(args.url or URL_SIMULACAO_PADRAO)
    except ValueError as erro:
        print(f"Erro: {erro}", file=sys.stderr)
        return 2

    if args.simular:
        resposta = resposta_simulada(url)
    else:
        # Trava ética: sem autorização explícita, nenhuma requisição sai.
        if not args.autorizado:
            if sys.stdin.isatty():
                if not confirmar_autorizacao():
                    print("Operação cancelada: autorização não confirmada.",
                          file=sys.stderr)
                    return 2
            else:
                print(
                    "Recusado: requisição real exige a flag --autorizado.\n"
                    + AVISO_ETICO
                    + "\nSe você tem autorização, rode de novo com --autorizado. "
                      "Para apenas estudar/demonstrar sem rede, use --simular.",
                    file=sys.stderr,
                )
                return 2
        try:
            resposta = buscar_real(url, timeout=args.timeout)
        except RuntimeError as erro:
            print(f"Erro: {erro}", file=sys.stderr)
            return 1

    texto = formatar(auditar(resposta), args.formato)
    print(texto)
    if args.saida:
        try:
            Path(args.saida).write_text(texto + "\n", encoding="utf-8")
        except OSError as erro:
            print(f"Erro: não foi possível salvar em {args.saida}: {erro}",
                  file=sys.stderr)
            return 1
        print(f"Relatório salvo em {args.saida}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
