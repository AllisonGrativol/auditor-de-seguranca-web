# Arquitetura — Auditor de Segurança Web

## Visão geral

Auditoria automatizada de cabeçalhos HTTP de segurança, CORS e cookies em
aplicações próprias ou autorizadas. MVP funcional em um único arquivo
`src/main.py`, somente biblioteca padrão do Python 3.10+ (testado em
2026-12-17).

## Componentes

- **Entrada e validação**: `argparse` em português; `validar_url()` aceita
  colar só o domínio (assume `https://`), exige http/https e rejeita
  credenciais embutidas na URL.
- **Trava ética**: sem `--simular`, nenhuma requisição sai antes de
  `--autorizado` ou da confirmação interativa digitando `AUTORIZADO`. Sem
  terminal e sem a flag, a ferramenta recusa com código de saída 2.
- **Coleta**: `buscar_real()` faz um único GET com `urllib` (timeout
  configurável, corpo limitado a 256 KB só para extrair o `<title>`);
  respostas de erro HTTP também são auditadas pelos cabeçalhos.
  `resposta_simulada()` devolve uma resposta fictícia local, sem rede, com
  acertos e problemas de propósito.
- **Núcleo de regras**: `auditar(resposta)` é função pura sobre um dict de
  resposta — 9 checagens com pesos somando 100 (HTTPS 10, HSTS 15, CSP 20,
  X-Content-Type-Options 10, anti-clickjacking 10, Referrer-Policy 10,
  Permissions-Policy 5, CORS 10, cookies 10), cada uma com status
  (ok/atenção/falha/info), detalhe e recomendação em português. A pureza
  permite testar tudo sem rede.
- **Saída**: `formatar()` gera texto legível ou JSON estruturado;
  `--saida` grava em arquivo.

## Fluxo

```text
URL -> validação -> autorização? -> GET real ou resposta simulada
    -> 9 checagens -> nota/conceito + recomendações -> texto/JSON (+ arquivo)
```

## Limites

Uma página por vez, sem login, sem análise de conteúdo/TLS em profundidade.
Ver "Limites honestos" no README.

## Princípios

- Menor fluxo completo, testável sem rede.
- Falhar de forma segura: na dúvida sobre autorização, não requisitar.
- Nenhuma credencial enviada ou coletada; nada é enviado a terceiros.
