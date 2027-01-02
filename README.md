# Kore Project Doctor

Diagnóstico estático e somente leitura para projetos de software. Identifica sinais de problemas de qualidade, segurança e estrutura e gera relatórios para orientar uma revisão humana.

## Versão 2.0.0

Este repositório contém o manifesto `kore.json`, a interface visual para Kore em `index.js` + `style.css`, um núcleo de análise em Python, interface de linha de comando, relatórios Markdown/JSON/SARIF, pontuação de saúde A–F, arquivo de configuração, ignore file, histórico de análises, servidor MCP, integração com linters locais e testes automatizados.

**Integração do catálogo:** o plugin inclui os três arquivos consumidos pelo instalador da Loja de Plugins: `kore.json`, `index.js` e `style.css`. O manifesto declara somente a permissão `ui.inject`. A interface é um analisador local no navegador; não depende do CLI Python para funcionar. A compatibilidade final precisa ser testada no Kore Desktop instalado.

## Tutorial de uso no Kore

1. Abra **Preferências → Loja de plugins** e instale o repositório do Kore Project Doctor.
2. Clique no botão flutuante **Project Doctor** para abrir o painel.
3. Expanda **Como usar o Project Doctor** para consultar o guia dentro do próprio plugin.
4. Em **01 / Projeto**, escolha a pasta raiz e clique em **Analisar projeto**.
5. Consulte **02 / Resumo** para os indicadores, a pontuação de saúde A–F e **03 / Achados** para os resultados. Use filtros por gravidade e a busca para encontrar arquivos ou códigos.
6. Em cada achado, leia **Como resolver** e clique em **Copiar prompt para IA**. Cole o prompt em um agente IA do Kore para que ele inspecione o contexto e proponha uma correção. Revise o diff e os testes antes de aceitar.
7. Exporte em **JSON**, **SARIF** ou **Markdown** pelos botões ao lado de Analisar projeto.

## Segurança por padrão

- Não importa nem executa código do projeto analisado.
- Não instala dependências e não acessa a rede.
- Não altera arquivos dentro do projeto analisado.
- Ignora diretórios comuns de dependências, builds, checkpoints e controle de versão.
- Limita a leitura de cada arquivo de código a 1 MB.
- Grava relatórios em um diretório de saída separado.
- Omite caminhos absolutos locais dos relatórios para reduzir exposição de nomes de usuário e diretórios.
- Segredos detectados são mostrados mascarados (4 primeiros + 4 últimos caracteres); o valor original nunca é gravado no relatório.

## Plugin Kore

No Kore Desktop, abra Preferências → Loja de plugins → Instalar via repositório e informe o endereço deste GitHub. O plugin adiciona o botão Project Doctor à interface. Selecione manualmente uma pasta de projeto e clique em Analisar projeto. Os relatórios podem ser exportados em JSON, SARIF ou Markdown. Cada achado inclui confiança, orientação de correção e um prompt contextualizado, pronto para copiar para um agente de IA do Kore. O agente deve confirmar o contexto antes de editar, propor alterações mínimas e executar testes. Quando uma pasta de workspace contém um projeto aninhado, o scanner identifica a raiz pelos manifests e arquivos de projeto mais próximos, evitando alertas incorretos de README/.gitignore da pasta externa.

O plugin lê somente arquivos selecionados pelo usuário, não executa código, não envia dados à rede e não grava dentro do projeto analisado. O limite é de 10.000 arquivos, 100 MB de leitura total e 1 MB por arquivo. A análise é heurística e cobre arquivos de código reconhecidos pelo scanner.

## Requisitos

Python 3.11 ou superior para a CLI; Node.js 20 para executar os testes do plugin.

## Instalação

```bash
python -m pip install .
```

Para executar diretamente do repositório:

```bash
PYTHONPATH=src python -m kore_project_doctor.cli /caminho/do/projeto
```

## Uso universal (plugin, navegador, servidor local, CLI)

- **Plugin Kore:** botão flutuante "Project Doctor" dentro do Kore Desktop (fluxo original).
- **Navegador (standalone):** abra `index.html` localmente. A análise roda no próprio navegador, sem rede e sem modificar arquivos.
- **Servidor local (UI + API):** rode `kore-project-doctor --serve --open` e use a UI no browser; nesse modo você também pode informar um caminho local para o servidor analisar.
- **CLI / CI:** use o comando `kore-project-doctor` para relatórios JSON/Markdown/SARIF.

### Servidor local (navegador + caminho por shell)

```bash
python -m kore_project_doctor --serve --open
# ou
kore-project-doctor --serve --host 127.0.0.1 --port 8765 --open
```

Abra `http://127.0.0.1:8765/`. A UI detecta a API local automaticamente e habilita o campo "Caminho local do projeto".

Notas de segurança/comportamento:
- O servidor escuta em `127.0.0.1` por padrão. Bind não-loopback exige `--allow-remote` (sem autenticação; use só em rede confiável).
- A UI mostra o motor usado: **navegador (JS)** ou **servidor local (Python)**. O modo Python cobre AST/métricas/grafo/linters; o modo JS é heurístico rápido no browser.
- No modo navegador, `.kore-doctorignore` e `kore-doctor.toml` (exclude/[[suppress]]) são aplicados quando estão na pasta selecionada.

## Uso (CLI)

Gera relatórios Markdown e JSON em uma pasta irmã do projeto analisado (para não modificar a pasta-alvo):

```bash
kore-project-doctor /caminho/do/projeto
```

Escolhe outro destino:

```bash
kore-project-doctor ./meu-projeto --output ./relatorios
```

Exibe JSON no terminal:

```bash
kore-project-doctor ./meu-projeto --json-only
```

Emite também relatório SARIF 2.1.0:

```bash
kore-project-doctor ./meu-projeto --sarif
```

Desativa a pontuação de saúde:

```bash
kore-project-doctor ./meu-projeto --no-score
```

Usa arquivo de configuração explícito:

```bash
kore-project-doctor ./meu-projeto --config ./kore-doctor.toml
```

Sai com erro se houver achados críticos ou altos:

```bash
kore-project-doctor ./meu-projeto --fail-on high
```

Executa linters locais detectados (ruff, eslint, tsc, golangci-lint, mypy, bandit):

```bash
kore-project-doctor ./meu-projeto --linters
```

Salva o histórico de análises em banco SQLite (baseline de achados novos/corrigidos/persistentes):

```bash
kore-project-doctor ./meu-projeto --history ~/.kore-doctor-history.sqlite
```

Inicia o servidor MCP stdio para o agente de IA do Kore:

```bash
kore-project-doctor --mcp
```

## Configuração (`kore-doctor.toml`)

Crie um `kore-doctor.toml` na raiz do projeto para ajustar a varredura. Exemplo em `kore-doctor.toml.example`:

```toml
[scan]
exclude = ["*.min.js", "dist/**"]
fail_on = "high"

[report]
sarif = true
score = true
mask_secrets = true

[[suppress]]
rule = "SEC001"
location = "*/config.py"
reason = "chave de teste intencional"
expires = "2027-06-30"
```

## Ignore file (`.kore-doctorignore`)

Crie um `.kore-doctorignore` na raiz do projeto para pular arquivos e pastas da varredura. Exemplo em `.kore-doctorignore.example`. O formato é por linha, com suporte a `*`, `?`, `[abc]` e `**`.

## Pontuação de saúde (A–F)

A nota começa em 100 e desconta por gravidade: crítico 35, alto 20, médio 10, baixo 5, info 2. Um achado crítico limita a nota no máximo a 69. Faixas: A 90–100, B 80–89, C 70–79, D 60–69, F 0–59.

## Análise AST e métricas Python

Para arquivos `.py`, o scanner usa a árvore sintática (AST, stdlib `ast`) sem executar o código, detectando padrões que regex linha a linha perde:

- `eval()`/`exec()`/`compile()` com argumento variável (não literal)
- `subprocess` com `shell=True`
- Comandos de shell montados por concatenação ou f-string
- SQL com `f-string`, `.format()` ou concatenação
- `DEBUG = True` ativado
- Imports não utilizados em funções e classes
- Segredos por entropia (strings aleatórias longas)
- Métricas: funções, classes, imports, maior função, complexidade ciclomática máxima, funções acima do limite (CC > 10)

## Análise JS/TS aprimorada

Para arquivos `.js`, `.jsx`, `.ts` e `.tsx`, o scanner detecta:

- `eval()` com argumento variável (não literal)
- `child_process` com `shell:true`
- SQL montado com template literal ou concatenação
- Segredos por entropia em atribuições
- Complexidade ciclomática aproximada (acima de 10 gera achado)
- Imports ES6 possivelmente não utilizados

## Regras específicas por linguagem

- **Java:** `Runtime.getRuntime().exec()` e `ProcessBuilder`
- **Go:** `exec.Command()`

## Histórico de análises (SQLite)

Use `--history <caminho-para-banco.sqlite>` para salvar cada execução em um banco SQLite local (fora do projeto analisado). Permite comparar runs anteriores e identificar achados novos, corrigidos e persistentes entre versões.

```bash
kore-project-doctor ./meu-projeto --history ~/.kore-doctor-history.sqlite
```

## Linters locais

Use `--linters` para executar linters locais detectados no PATH como motores opcionais de validação (sem instalar nada):

- Python: `ruff`, `mypy`, `bandit`
- JavaScript/TypeScript: `eslint`, `tsc`
- Go: `golangci-lint`

```bash
kore-project-doctor ./meu-projeto --linters
```

## Servidor MCP para o agente do Kore

Use `--mcp` para iniciar o servidor MCP stdio, expondo duas ferramentas só de leitura ao agente de IA do Kore:

- `escanear_projeto(pasta)` — diagnóstico estático com nota, resumo e achados mascarados
- `checar_trecho(texto, nome_arquivo?)` — revisão de trecho antes de ser escrito

```bash
kore-project-doctor --mcp
```

## Pre-commit hook

Copie `pre_commit.py` para `.git/hooks/pre-commit` para barrar commits com achados críticos ou altos:

```bash
cp pre_commit.py .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

Para pular uma vez: `git commit --no-verify`.

## Exemplos de uso

### Analisar um projeto e exportar SARIF para GitHub Code Scanning

```bash
kore-project-doctor ./meu-projeto --sarif --output ./relatorios
```

### Analisar com pontuação de saúde e gravar histórico

```bash
kore-project-doctor ./meu-projeto --score --history ~/.kore-doctor-history.sqlite
```

### Analisar com linters locais

```bash
kore-project-doctor ./meu-projeto --linters
```

### Usar como servidor MCP para o agente de IA do Kore

```bash
kore-project-doctor --mcp
```

## SARIF 2.1.0

O relatório SARIF é compatível com GitHub Code Scanning e outros ingestores. Cada regra vira uma `toolingRule` e cada achado um `result` com nível, localização, confiança e severidade.

### Exemplo de saída SARIF

```json
{
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "Kore Project Doctor",
          "version": "2.0.0",
          "informationUri": "https://github.com/fatalitylabs/Kore-Project-Doctor",
          "rules": [
            {
              "id": "SEC001",
              "name": "hardcoded-secret",
              "shortDescription": { "text": "Possível segredo hardcoded" },
              "fullDescription": { "text": "Possível segredo hardcoded. Achado heurístico, exige revisão humana." },
              "help": { "text": "Mova o valor para variável de ambiente ou cofre de segredos." }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "SEC001",
          "level": "error",
          "message": { "text": "[HIGH] Valor mascarado: s3cr…90z. Revise o contexto; isto não confirma uma vulnerabilidade." },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "src/config.py" },
                "region": { "startLine": 5, "startColumn": 1 }
              }
            }
          ],
          "properties": {
            "confidence": "HIGH",
            "severity": "critical",
            "title": "Possível segredo hardcoded"
          }
        }
      ]
    }
  ]
}

## Verificações incluídas

| Código | Verificação | Gravidade inicial | Confiança | Detecção |
|---|---|---|---|---|
| SEC001 | Possíveis segredos hardcoded | Crítica | Alta | Regex |
| SEC002 | Uso de `eval()` | Alta | Alta | Regex |
| SEC003 | Padrões de execução de comandos | Alta | Alta | Regex |
| SEC004 | Possível SQL por concatenação | Média | Média | Regex |
| SEC005 | Execução dinâmica com variável | Alta | Média | AST (Python/JS) |
| SEC006 | `subprocess`/`child_process` com shell | Alta | Alta | AST (Python/JS) |
| SEC007 | Comando de shell montado dinamicamente | Alta | Média | AST (Python/JS) |
| SEC008 | SQL montado com f-string/template | Alta | Alta | AST (Python/JS) |
| SEC009 | Possível segredo por entropia | Média | Baixa | Entropia (Python/JS) |
| BUG001 | TODO/FIXME/HACK/XXX | Baixa | Média | Regex |
| BUG002 | Captura ampla de exceções | Média | Média | Regex |
| QLT001 | Arquivos com mais de 1.000 linhas | Baixa | Baixa | Regex |
| QLT002 | Import não utilizado | Baixa | Média | AST (Python/JS) |
| JAVA001 | `Runtime.exec` / `ProcessBuilder` (Java) | Alta | Média | Regex |
| GO001 | `exec.Command` (Go) | Alta | Média | Regex |
| CFG001 | Modo debug ativado | Média | Média | AST (Python) |
| STR001 | Ausência de README | Baixa | Confirmado | Estrutura |
| STR002 | Ausência de .gitignore | Baixa | Confirmado | Estrutura |
| DEP001 | package.json inválido | Média | Confirmado | Manifesto |

Os achados são heurísticos e não provam, isoladamente, que exista uma vulnerabilidade ou bug. Cada achado inclui um nível de confiança (Confirmado, Alta, Média, Baixa).

## Grafo de dependências e criticidade

O scanner constrói um grafo de dependências baseado em statements de import/require, permitindo identificar arquivos críticos (arquivos com muitos dependentes).

O campo `dependents` em cada achado indica quantos outros arquivos dependem daquele arquivo, ajudando a priorizar correções em arquivos com maior impacto.

## Prompt para agente de IA (dez blocos)

Cada achado gera um prompt estruturado em dez blocos, pronto para copiar para um agente de IA do Kore:

1. **PERSONA** — engenheiro de software sênior, diagnóstico estático e correção segura
2. **OBJETIVO** — menor alteração possível, compatível com a arquitetura existente
3. **CONTEXTO** — código, severidade, confiança, arquivo, linha, mensagem e orientação
4. **EXECUÇÃO** — plano sugerido com passos de correção
5. **RESTRIÇÕES** — regras obrigatórias de inspeção, sem segredos, sem refatorações não relacionadas
6. **FORMATO** — resposta em português, começa pela inspeção do contexto
7. **REGRAS** — somente leitura até confirmar, nenhuma alteração destrutiva sem autorização
8. **FALLBACK** — relatar falso positivo com evidência se o contexto não sustentar a correção
9. **BUILD** — placeholders `{{BUILD_COMMAND}}` e `{{TEST_COMMAND}}` para comandos reais do projeto

## Testes

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
node --test tests/plugin.test.cjs
```

## Modos de execução

| Modo | Como usar | Quando usar |
|---|---|---|
| Plugin Kore | instalar via loja de plugins | dentro do Kore Desktop |
| Navegador standalone | abrir `index.html` | análise rápida local, sem backend |
| Servidor local | `python -m kore_project_doctor --serve --open` | navegador + scan por caminho local (shell/automação) |
| CLI | `kore-project-doctor <pasta>` | CI, scripts, relatórios em disco |
| MCP stdio | `kore-project-doctor --mcp` | agente/tooling MCP |

## Limitações da versão 2.0.0

- A análise de segurança usa padrões locais, não uma base de CVEs.
- Não resolve dependências transitivas nem verifica vulnerabilidades online.
- A detecção de tecnologias e dependências é inicial.
- Não substitui linters, compiladores, testes, SAST especializado ou revisão profissional.
- Não aplica correções automáticas: fornece recomendações e prompts para o agente de IA, que deve validar o contexto e obter autorização para ações destrutivas.
- O grafo de dependências é aproximado (baseado em statements de import/require).
- A complexidade ciclomática para JS/TS/Java/Go é aproximada (regex).

## Otimizações de desempenho

- **Cache de leitura de arquivos**: arquivos lidos são armazenados em cache em memória para evitar re-leituras em múltiplas passagens, melhorando a performance em projetos grandes.
- **Análise em paralelo (planejada)**: varredura de arquivos em paralelo usando threads para projetos grandes (em implementação).

## Licença

MIT.
