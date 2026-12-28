# Kore Project Doctor

Diagnóstico estático e somente leitura para projetos de software. Identifica sinais de problemas de qualidade, segurança e estrutura e gera relatórios para orientar uma revisão humana.

## Versão 1.0.0

Este repositório contém o manifesto `kore.json`, um núcleo de análise em Python, interface de linha de comando, relatórios Markdown/JSON e testes automatizados.

**Importante sobre a integração:** o formato público de execução de plugins do Kore ainda precisa ser confirmado. O manifesto segue os campos de identificação usados no formulário de publicação (ID e versão), mas o campo `entrypoint` não deve ser considerado prova de que o host executará diretamente o CLI Python. A publicação no catálogo e a execução integrada são etapas diferentes.

## Segurança por padrão

- Não importa nem executa código do projeto analisado.
- Não instala dependências e não acessa a rede.
- Não altera arquivos dentro do projeto analisado.
- Ignora diretórios comuns de dependências, builds e controle de versão.
- Limita a leitura de cada arquivo de código a 1 MB.
- Grava relatórios em um diretório de saída separado.
- Omite caminhos absolutos locais dos relatórios para reduzir exposição de nomes de usuário e diretórios.

## Requisitos

Python 3.11 ou superior.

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
```

## Limitações da versão 1.0

- A análise de segurança usa padrões locais, não uma base de CVEs.
- Não resolve dependências transitivas nem verifica vulnerabilidades online.
- A detecção de tecnologias e dependências é inicial.
- Não substitui linters, compiladores, testes, SAST especializado ou revisão profissional.
- Não aplica correções automáticas.

## Próximas etapas

- Analisadores específicos por linguagem.
- Integração opcional com linters instalados localmente.
- Auditoria de dependências com fontes de vulnerabilidades verificáveis.
- Métricas de arquitetura e complexidade.
- Adaptador nativo para o Kore após validação do contrato de plugins.
- Sugestões de correção e patches com aprovação explícita.

## Licença

MIT.
