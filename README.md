# Auditor de Segurança Web

![Auditor de Segurança Web](assets/banner.svg)

<p align="center"><img src="assets/logo.svg" alt="Logotipo Auditor de Segurança Web" width="120"></p>

Auditoria automatizada de cabeçalhos HTTP de segurança, CORS e cookies em aplicações próprias ou autorizadas.

> **Status:** MVP funcional testado em 2026-12-17 — CLI em Python (só biblioteca padrão), 18 testes automatizados passando, modo de simulação offline e trava de autorização antes de qualquer requisição real.

## ⚠️ Uso ético e autorizado (leia antes)

Esta é uma ferramenta **educacional e defensiva** de cibersegurança, feita para você conferir a configuração de segurança dos **seus próprios** sites. Use **somente** em sites seus ou com **autorização expressa e documentada** do responsável. Auditar sites de terceiros sem permissão pode violar termos de uso e a legislação aplicável — e não é o objetivo deste projeto.

A ferramenta reforça isso no código: a requisição real (um único GET comum, sem exploração, sem força bruta, sem credenciais) só acontece com a flag `--autorizado` (ou confirmação interativa digitando `AUTORIZADO`). Sem isso, ela recusa e explica o motivo. Para estudar e demonstrar sem tocar na rede, use `--simular`.

## O que ela faz

- Faz **um GET comum** na URL e audita a resposta (inclusive respostas de erro HTTP, cujos cabeçalhos também importam).
- Checa **HTTPS**, **HSTS**, **Content-Security-Policy** (incluindo `'unsafe-inline'`/`'unsafe-eval'`), **X-Content-Type-Options**, **anti-clickjacking** (`X-Frame-Options` ou `frame-ancestors`), **Referrer-Policy**, **Permissions-Policy**, **CORS** permissivo (`*`, e o caso grave `*` + credenciais) e as flags **Secure/HttpOnly/SameSite** de cada cookie. Mostra também o título da página.
- Gera **nota de 0 a 100 com conceito (A–F)** e **recomendações** práticas em português para cada problema.
- Saída em **texto** ou **JSON** (`--formato`), com opção de salvar em arquivo (`--saida`).
- Modo **`--simular` / `--offline`**: nenhuma requisição; audita uma resposta fictícia local com acertos e problemas de propósito, ideal para aprender e demonstrar.
- Validação de URL (rejeita credenciais embutidas e esquemas que não sejam http/https) e mensagens de erro claras em português.

## Instalação

Requer apenas **Python 3.10+** — nenhuma dependência externa, nada para instalar com pip.

```bash
git clone https://github.com/AllisonGrativol/auditor-de-seguranca-web.git
cd auditor-de-seguranca-web
python3 src/main.py --help
```

## Uso

### 1. Simulação offline (sem rede, para estudar)

```bash
python3 src/main.py https://exemplo.com.br/ --simular
```

Saída real:

```text
[SIMULAÇÃO — resposta fictícia local, nenhuma requisição foi feita]
URL auditada: https://exemplo.com.br/
Status HTTP: 200
Título da página: Site Fictício de Exemplo
Nota de segurança: 51/100 (conceito D)

Checagens:
  ✅ HTTPS (10/10): A página foi servida via HTTPS.
  ✅ HSTS (Strict-Transport-Security) (15/15): Presente com max-age=31536000.
  ❌ Content-Security-Policy (CSP) (0/20): Cabeçalho ausente.
  ✅ X-Content-Type-Options (10/10): Presente com 'nosniff'.
  ❌ Anti-clickjacking (0/10): Sem X-Frame-Options válido e sem frame-ancestors na CSP.
  ✅ Referrer-Policy (10/10): Presente: strict-origin-when-cross-origin.
  ❌ Permissions-Policy (0/5): Cabeçalho ausente.
  ⚠️  CORS (4/10): Access-Control-Allow-Origin: * — qualquer site pode ler esta resposta no navegador.
  ⚠️  Cookies (2/10): sessao_ficticia: falta secure, samesite; preferencia: falta httponly.

Recomendações:
  1. Adicione uma CSP restritiva, ex.: Content-Security-Policy: default-src 'self' (teste em modo report-only antes de bloquear).
  2. Adicione X-Frame-Options: SAMEORIGIN (ou frame-ancestors 'self' na CSP) para impedir que seu site seja embutido em iframe de terceiros.
  3. Adicione, ex.: Permissions-Policy: camera=(), microphone=(), geolocation=() para desligar recursos que o site não usa.
  4. Se a página não é uma API pública, restrinja às suas próprias origens.
  5. Defina cookies com Secure (só HTTPS), HttpOnly (sem acesso via JavaScript) e SameSite=Lax ou Strict.
```

### 2. Auditar um site seu (requisição real, com autorização)

```bash
python3 src/main.py https://meusite.com.br/ --autorizado
```

Sem `--autorizado` (e fora de um terminal interativo), a ferramenta recusa:

```text
Recusado: requisição real exige a flag --autorizado.
USO ÉTICO: esta ferramenta é educacional e defensiva. Use SOMENTE em sites seus ou com autorização expressa e documentada do responsável. Não audite sites de terceiros sem permissão.
Se você tem autorização, rode de novo com --autorizado. Para apenas estudar/demonstrar sem rede, use --simular.
```

### 3. Saída em JSON e salvando em arquivo

```bash
python3 src/main.py https://meusite.com.br/ --autorizado --formato json --saida relatorio.json
python3 src/main.py --simular --formato json
```

## Testes

18 testes com `unittest` (biblioteca padrão), **sem rede real** — a rede é mockada e o modo simulado é exercitado de ponta a ponta, incluindo a recusa sem autorização, a nota máxima de uma resposta bem configurada e os problemas conhecidos da simulação:

```bash
python3 -m unittest discover -s tests -v
# Ran 18 tests ... OK
```

## Limites honestos

- Audita **uma única página/resposta**: não navega pelo site, não faz login e não vê páginas internas — cabeçalhos podem variar entre rotas.
- A nota é um **guia educacional** com pesos escolhidos pelo projeto, não uma certificação: nota alta não garante que o site é seguro (não testa XSS, SQLi, autenticação, TLS em profundidade etc.), e nota baixa em item específico pode ser aceitável em alguns contextos (ex.: CORS `*` numa API realmente pública).
- Lê só o começo do corpo da resposta (para o título); não analisa o HTML/JS da página.
- Segue redirecionamentos padrão do `urllib`; a URL final auditada é a mostrada no relatório.
- A trava `--autorizado` é uma confirmação de responsabilidade, não uma verificação legal: quem usa responde pelo uso.

## Estrutura

```text
.
├── assets/banner.svg
├── docs/architecture.md
├── src/main.py          # CLI completa (biblioteca padrão)
├── tests/test_main.py   # 18 testes, sem rede real
├── PROMPT-MUSE.md
├── .gitignore
├── LICENSE
└── README.md
```

## Roadmap

- [x] Definir o menor caso de uso funcional
- [x] Implementar o núcleo com testes
- [x] Adicionar exemplo reproduzível de uso (modo `--simular`)
- [x] Revisar segurança, privacidade e limites (trava de autorização)
- [ ] Auditar várias URLs de um arquivo (só do mesmo site autorizado)
- [ ] Comparar dois relatórios para ver evolução da nota

## PROMPT PARA COLOCAR NO MUSE

Copie o texto abaixo e cole no Muse para ele instalar, implementar, testar e deixar esta ferramenta funcionando no seu computador:

```text
Muse, instale e deixe funcionando neste computador a ferramenta Auditor de Segurança Web.

Repositório: https://github.com/AllisonGrativol/auditor-de-seguranca-web
O que ela é: Auditoria automatizada de cabeçalhos HTTP de segurança, CORS e cookies em aplicações próprias ou autorizadas.
Topics do projeto: python, cybersecurity, web-security, http, auditing, educacao

Faça tudo, nesta ordem, sem pular etapa:

1. ANALISE O REPOSITÓRIO INTEIRO antes de programar: README.md, docs/architecture.md, descrição, topics e estrutura de pastas. Entenda qual é a ferramenta, para quem ela serve e qual é o menor funcionamento real e útil dela. Se algo estiver ambíguo, escolha a opção mais simples e segura e me diga o que escolheu.

2. IMPLEMENTE O CÓDIGO COMPLETO E FUNCIONAL dentro de src/, certinho e organizado: ponto de entrada claro (ex.: src/main.py ou CLI equivalente), código limpo e comentado em português onde ajudar, mensagens de erro claras, sem senha/token/dado pessoal no código, e requirements.txt ou pyproject.toml quando houver dependências (prefira biblioteca padrão e ferramentas gratuitas). Nada de código de mentira, função vazia ou "TODO" no caminho principal.

3. CRIE TESTES em tests/ cobrindo o caminho principal e os erros mais comuns, e RODE os testes até todos passarem. Se um teste falhar, corrija o código, não o teste só para passar.

4. INSTALE A FERRAMENTA NESTE COMPUTADOR: baixe/clone o repositório, instale as dependências, configure o que for preciso e deixe um comando ou atalho pronto para eu usar. Peça minha confirmação antes de instalar algo fora da pasta do projeto ou que peça permissão de administrador, e não apague meus arquivos.

5. DOCUMENTE INSTALAÇÃO E USO passo a passo no README, em português brasileiro simples, com exemplos reais de comando (entrada e saída esperada), para qualquer pessoa saber utilizar a ferramenta certinho sem precisar adivinhar nada. Atualize o README somente com o que foi realmente implementado e testado — nunca apresente como pronto algo que não funciona.

6. ORGANIZE AS IMAGENS: mantenha o banner em assets/banner.svg referenciado no topo do README e, quando fizer sentido, adicione diagrama ou imagem de exemplo em assets/ explicando o fluxo da ferramenta. Deixe a estrutura profissional: README, PROMPT-MUSE.md, docs/architecture.md, LICENSE, .gitignore, src/, tests/ e assets/.

SEGURANÇA E ÉTICA: esta é uma ferramenta educacional/defensiva. Ela só pode ser usada em sistemas próprios, laboratório local ou alvos com autorização expressa e escopo documentado. Não implemente função para invadir, danificar, roubar dados ou burlar proteção de terceiros; inclua esse aviso no README e, quando fizer sentido, uma confirmação de autorização antes de executar.

7. VERIFIQUE EXECUTANDO DE VERDADE: rode a ferramenta com um exemplo real, mostre a saída, rode os testes de novo e só considere pronto quando funcionar. No final, me entregue um resumo curto: o que a ferramenta faz, onde ficou instalada, o comando para usar, o que foi testado e passou, e como desinstalar se eu quiser.

Meta: sair de repositório só organizado para ferramenta nota 10 — funcionando, testada, documentada e bonita.

AUTONOMIA TOTAL (prompt único): este é um super prompt de ponta a ponta — eu mando uma vez só e você faz tudo lá dentro, sem eu precisar mandar vários comandos depois. Não pare no meio, não faça perguntas desnecessárias e decida sozinho todos os detalhes razoáveis (estrutura, nomes de arquivos, biblioteca gratuita, formato de saída). Só pare e me pergunte se houver bloqueio real de permissão/segurança ou uma decisão que só eu posso tomar. Se uma etapa falhar, tente outra forma segura antes de desistir, e continue até a ferramenta estar funcionando e testada.
```

## Licença

MIT. Consulte `LICENSE`.
