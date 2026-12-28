# Kore Project Doctor

Diagnóstico estático e somente leitura para projetos de software. Identifica sinais de problemas de qualidade, segurança e estrutura e gera relatórios para orientar uma revisão humana.

## Versão 1.5.0

Este repositório contém o manifesto `kore.json`, a interface visual para Kore em `index.js` + `style.css`, um núcleo de análise em Python, interface de linha de comando, relatórios Markdown/JSON e testes automatizados.

**Integração do catálogo:** o plugin inclui os três arquivos consumidos pelo instalador da Loja de Plugins: `kore.json`, `index.js` e `style.css`. O manifesto declara somente a permissão `ui.inject`. A interface é um analisador local no navegador; não depende do CLI Python para funcionar. A compatibilidade final precisa ser testada no Kore Desktop instalado.

## Tutorial de uso no Kore

1. Abra **Preferências → Loja de plugins** e instale o repositório do Kore Project Doctor.
2. Clique no botão flutuante **Project Doctor** para abrir o painel.
3. Expanda **Como usar o Project Doctor** para consultar o guia dentro do próprio plugin.
4. Em **01 / Projeto**, escolha a pasta raiz e clique em **Analisar projeto**.
5. Consulte **02 / Resumo** para os indicadores e **03 / Achados** para os resultados. Use filtros por gravidade e a busca para encontrar arquivos ou códigos.
6. Em cada achado, leia **Como resolver** e clique em **Copiar prompt para IA**. Cole o prompt em um agente IA do Kore para que ele inspecione o contexto e proponha uma correção. Revise o diff e os testes antes de aceitar.
7. Exporte em **JSON** ou **Markdown** pelos botões ao lado de Analisar projeto.

## Tutorial rápido no Kore

1. Abra o botão flutuante **Project Doctor**.
2. Expanda o guia **Como usar o Project Doctor** no início do painel.
3. Clique no card **Selecionar pasta do projeto** e escolha a pasta raiz.
4. Clique em **Analisar projeto** para executar o diagnóstico local.
5. Revise os indicadores, use os filtros e a busca para localizar achados.
6. Em cada achado, consulte **Como resolver** e copie o prompt para um agente IA do Kore. Peça que ele confirme o contexto, faça a menor correção e execute testes; revise as alterações antes de aceitá-las.
7. Exporte em JSON ou Markdown quando necessário.
8. Clique em **Resetar análise** para limpar resultados, liberar a seleção atual e começar outra análise.

## Segurança por padrão

- Não importa nem executa código do projeto analisado.
- Não instala dependências e não acessa a rede.
- Não altera arquivos dentro do projeto analisado.
- Ignora diretórios comuns de dependências, builds e controle de versão.
- Limita a leitura de cada arquivo de código a 1 MB.
- Grava relatórios em um diretório de saída separado.
- Omite caminhos absolutos locais dos relatórios para reduzir exposição de nomes de usuário e diretórios.

## Plugin Kore

No Kore Desktop, abra Preferências → Loja de plugins → Instalar via repositório e informe o endereço deste GitHub. O plugin adiciona o botão Project Doctor à interface. Selecione manualmente uma pasta de projeto e clique em Analisar projeto. Os relatórios podem ser exportados em JSON ou Markdown. Cada achado inclui orientação de correção e um prompt contextualizado, pronto para copiar para um agente de IA do Kore. O agente deve confirmar o contexto antes de editar, propor alterações mínimas e executar testes.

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

## Uso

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

## Verificações incluídas

| Código | Verificação | Gravidade inicial |
|---|---|---|
| SEC001 | Possíveis segredos hardcoded | Crítica |
| SEC002 | Uso de `eval()` | Alta |
| SEC003 | Padrões de execução de comandos | Alta |
| SEC004 | Possível SQL por concatenação | Média |
| BUG001 | TODO/FIXME/HACK/XXX | Baixa |
| BUG002 | Captura ampla de exceções | Média |
| QLT001 | Arquivos com mais de 1.000 linhas | Baixa |
| STR001 | Ausência de README | Baixa |
| STR002 | Ausência de .gitignore | Baixa |
| DEP001 | package.json inválido | Média |

Os achados são heurísticos e não provam, isoladamente, que exista uma vulnerabilidade ou bug.

## Testes

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
node --test tests/plugin.test.cjs
```

## Limitações da versão 1.5.0

- A análise de segurança usa padrões locais, não uma base de CVEs.
- Não resolve dependências transitivas nem verifica vulnerabilidades online.
- A detecção de tecnologias e dependências é inicial.
- Não substitui linters, compiladores, testes, SAST especializado ou revisão profissional.
- Não aplica correções automáticas: fornece recomendações e prompts para o agente de IA, que deve validar o contexto e obter autorização para ações destrutivas.

## Próximas etapas

- Analisadores específicos por linguagem.
- Integração opcional com linters instalados localmente.
- Auditoria de dependências com fontes de vulnerabilidades verificáveis.
- Métricas de arquitetura e complexidade.
- Interface Liquid Glass reforçada, títulos em blocos independentes, guia interativo integrado, filtros, busca, orientações de correção e prompts copiáveis para agentes de IA.
- Sugestões de correção e patches com aprovação explícita.

## Licença

MIT.
