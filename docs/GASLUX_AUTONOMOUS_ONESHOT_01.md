# GASLUX — AUTONOMOUS-ONESHOT-01

Implementação parcial, sujeita a Safety independente e integração. A Definition of Done
integral **não está satisfeita**: falta uma comparação funcional real com estas alterações.
Agente: OpenAI Codex; conta GitHub da execução: `Dinisiho`. Não há promoção de backend.

## Baselines e investigação

Checkout observado: `main@07885afb86a48ad44aeefefabaa342aa3bfa495b`;
produto: `dev@b65d5127facef5fd065b972ea0b76222c9c7691e`.
Foram consultados AGENTS.md, AI_POLICY.md, CONTRIBUTING.md, ARCHITECTURE.md,
RELEASES.md, as skills context-management/failure-analysis/task-planning/history-reuse,
os contratos funcionais, os quatro workflows de agentes e os módulos de isolamento,
progresso, routing, checkpoint, geração e publicação relevantes.

A [PR #601](https://github.com/LMhdez/gaslux/pull/601) é referência metodológica,
não uma baseline de instalação completa. Usa mídia exata, pesquisa upstream,
reutilização do laboratório Q4OS/Hop, diagnóstico do log série real e controlos
negativos. Distingue live boot de instalação, retorno ao Windows e recuperação.
O gerador atual já tem isolamento, escopos multificheiro, oráculos, migração de
checkpoints como propostas não confiáveis e feedback limitado. Reutiliza-se isso.
Não se repete o desenvolvimento Nobara.

Observações verificadas:

| Evidência | Resultado e implicação |
|---|---|
| [CLOCK #51288015909](https://github.com/LMhdez/gaslux/actions/runs/51288015909), log lido | 74 PRs de produto abertas antes/depois, redução zero, `ORPHAN_BRANCH` na #431. CI verde não mediu entrega funcional. |
| [Factory #51293772366](https://github.com/LMhdez/gaslux/actions/runs/51293772366), log lido | `no_unclaimed_historical_reconciliation`; um ciclo pode terminar sem trabalho elegível. |
| [Probe #51156466002](https://github.com/LMhdez/gaslux/actions/runs/51156466002), jobs/steps | Falhou no requisito de candidato Qwen aceite; o passo de geração terminou verde. Os logs/artefactos desse job devolveram HTTP 403, pelo que a causa interna não foi inferida. |
| [PR #600](https://github.com/LMhdez/gaslux/pull/600), descrição e diff integrados | Documenta escrita seguida de timeout e leituras de ficheiro inexistente. O fence e o conselho para escrever diretamente já estão em main; não são reimplementados. |
| Histórico #597 e execuções CLOCK recentes | O trigger inverso Integrator→CLOCK já foi removido. Cancelamentos de runs pendentes não provam cancelamento do modelo ativo: GitHub conserva apenas um pending por grupo, mesmo com `cancel-in-progress: false`. |

As falhas têm causas de contrato, contexto, agendamento, elegibilidade e runtime,
além do comportamento do modelo. As lacunas gerais descobertas por nome de módulo
continuam a ter objetivos menos específicos que os contratos registados; este patch
não certifica a conclusão funcional desses objetivos amplos.

Documentação oficial consultada:

- OpenCode [CLI](https://github.com/anomalyco/opencode/blob/v1.19.6/packages/web/src/content/docs/cli.mdx)
  e [Zen](https://github.com/anomalyco/opencode/blob/v1.19.6/packages/web/src/content/docs/zen.mdx),
  na versão usada. `--session`/`--continue` conservam sessões, mas não substituem a
  revalidação externa dos bytes; não se restaura scratch arbitrário.
- Ollama [context length](https://docs.ollama.com/context-length): contexto aumenta memória;
  mantém-se o contexto revisto de 16384, não o máximo anunciado pelo modelo.
- Catálogo Zen corrente e regras de admissão existentes: preço zero e ferramentas.
  A documentação web OpenRouter devolveu HTTP 403; não se assumiu disponibilidade.
- GitHub Actions [limites](https://docs.github.com/en/actions/reference/limits) e
  [concorrência](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency).
  Permanecem runners standard, limites existentes e serviços gratuitos admitidos.

## Alterações integradas no mecanismo existente

`prepare_task` produz um contrato antes da inferência: identidade/base, hash do objetivo,
preimages/dependências, escopo, comando de aceitação, mínimo de casos e guardrails.
Uma dependência GASLUX importada e ausente fora do escopo admitido bloqueia a geração.
O objetivo textual não é duplicado no contexto. As sessões nativas conservam uma
referência compacta à missão completa e ao papel da etapa atual.

O orçamento de sessão usa a velocidade de descodificação medida no warmup e nas
chamadas reais, com margem e estimativa menor para as duas edições de consumer dos
contratos registados. Amostras inválidas usam os limites anteriores. Nenhuma medida
pode aumentar os tetos de chamada, sessão ou job. O preflight de isolamento local
passa a preceder o carregamento do modelo.

Três rejeições consecutivas da mesma categoria no mesmo binding bloqueiam nova
inferência. A segunda repetição já seleciona a reconstrução existente; o bloqueio
fica fundamentado no relatório e no feedback persistido. Mudanças de contexto
invalidam esse binding. Um checkpoint continua a ser revalidado antes desse bloqueio;
aceitação, scope, AST, testes, Safety e Publisher mantêm-se separados.

Cada tentativa recebe `mission_sha256` e métricas: sessões do modelo, checkpoints
revalidados, tempo observado das chamadas de inferência, tempo de validação,
tokens reportados e aceitação funcional do candidato. Uso de tokens ausente é `null`,
nunca zero. Warmup permanece no campo próprio. Tempos de inferência incluem transporte;
tempos de validação incluem verificações determinísticas, não apenas CPU de testes.
Um checkpoint não conta como conclusão, e aceitação do gerador não significa integração.

O piloto PR existente é autorizado também para a branch exata desta missão, com a
lacuna real pendente `test-gap-q4os-preflight`. Continua local, sem credenciais cloud,
sem Publisher e sem merge. Os gates de main dos jobs privilegiados não mudam.
Não se criam workflows, agentes, serviços ou dependências de produção.

## Validação reproduzível e limites

```sh
python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_opencode_dev_generator.py
python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_dev_autonomy.py
python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_agent_trusted_publish.py
GASLUX_FUNCTIONAL_TEST_SOURCE=/path/to/2dcbca09531e2eed8860de366d1de5f17feed8e5 \
  python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_functional_contracts.py
python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_opencode_workspace.py
```

Passaram 72 testes de geração, 93 de autonomia, 17 do Publisher e 4 dos contratos
com a fixture fixada pelo workflow. O dev atual já contém as funções e não serve
como fixture de pré-implementação desses três contratos. A suíte workspace tem
35 testes, com 2 falhas e 2 erros neste kernel sem Landlock; o resultado foi
reproduzido no main base sem alterações. Não se omitiram esses testes.
Sintaxe Python e `git diff --check` passam. Ruff não aponta problemas nas linhas
acrescentadas; os ficheiros base já têm dívida de lint/formatação.
Actionlint 1.7.7 valida o workflow com a exceção local da etiqueta `ubuntu-26.04`,
que essa versão antiga não conhece e que os jobs reais já utilizam.

Uma tentativa real com OpenCode 1.19.6, catálogo Zen corrente e dev exato recusou
`LANDLOCK_UNAVAILABLE` em 0.02s, antes de inferência ou execução de testes.
O ambiente não foi desprotegido para contornar essa recusa.
A comparação real foi iniciada no CLOCK existente:
[run #51296294107](https://github.com/LMhdez/gaslux/actions/runs/51296294107),
`role=opencode-probe`, `probe_gap=test-gap-q4os-preflight`, `probe_provider=compare`.
Usa main base, não este patch; o resultado e o ensaio PR posterior devem ser lidos
nos checks dos respetivos SHAs. Não se infere um candidato aceite do estado do job.

Não existe ainda um ganho de produtividade medido antes/depois. Para comparar,
usar mesma missão, base, versões e critérios, e os receipts `gen-cloud.json` e
`gen-local.json` do CLOCK. Comparar aceitação funcional, elapsed, tokens (ou
indisponível), sessões/tentativas, revalidações, repetição e saídas do backlog.
Não usar número de commits/PRs como produtividade. Os ensaios desta sessão não
publicam candidatos nem introduzem intervenção humana dentro da geração;
esta intervenção de engenharia não é contabilizada como autonomia do sistema.
Não há estimativa inventada de tokens, taxa de sucesso ou custo faturado.

## Critérios de aceitação

| ID | Estado desta entrega |
|---|---|
| AC-01 | Contrato e dependências antes da inferência; objetivos gerais ainda exigem especificação funcional mais completa. |
| AC-02 | Escopo multificheiro existente preservado e testes verdes; ensaio real multificheiro deste patch não demonstrado. |
| AC-03 | Checkpoints existentes continuam sujeitos a revalidação; testes de recuperação verdes. Sem nova prova real de interrupção. |
| AC-04 | Rotas/cooldown/fallback existentes preservados; prova real de recuperação deste patch pendente. |
| AC-05 | Diagnósticos e reparação limitada preservados; testes verdes. |
| AC-06 | Novo bloqueio de repetição com binding exato testado; reconstrução existente preservada. |
| AC-07 | Testes de rejeição de scope, bytes, sintaxe, casos insuficientes e oráculos verdes; isolamento local bloqueado corretamente. |
| AC-08 | Deduplicação existente preservada; suíte de autonomia verde. Sem publicação neste ensaio. |
| AC-09 | Encaminhamento ao Safety/Integrator existente pela PR; integração não demonstrada. |
| AC-10 | Serviços gratuitos admitidos e limites mantidos; sem hardware ou dependência paga novos. |
| AC-11 | Pendente de candidato funcional Qwen aceite em execução real. |
| AC-12 | Pendente de candidato funcional cloud gratuito aceite em execução real. |
| AC-13 | Não demonstrado; métricas acrescentadas, sem fabricar comparação. |
| AC-14 | 186 testes das suítes principais verdes; 4 falhas/erros workspace reproduzidos na baseline; CI e Safety independentes pendentes. |

A regra ativa `gaslux-production-target-confinement` impede atualizações de branches
fora de main/dev/stable. Não se altera a regra nem se usa bypass. Resultados posteriores
podem ser anexados ao corpo da PR sem modificar os bytes testados. Não há autorização
para stable, discos físicos ou para o implementador aprovar o próprio Safety.

## Adenda dos logs reais após a primeira publicação

O conector GitHub da mesma conta conseguiu ler o job histórico cujo download CLI
fora recusado. O run #51156466002 durou 401.56s na geração local e recusou
`NATIVE_COMMAND_SCOPE`, com cinco erros bash e dois read. A observação inicial de
HTTP 403 continua a descrever o cliente CLI, não indisponibilidade absoluta da prova.

O run #51296294107 terminou em falha. A cloud gastou 25.27s, com Gemini recusado
por `UPSTREAM_UNAVAILABLE`/HTTP 503 após chamadas completadas e OpenRouter por
quota HTTP 429; ambos sem candidato aceite. A fallback local gastou 699.75s e
recusou `CLI_TIMEOUT`/`UPSTREAM_HEADERS_TIMEOUT`. No primeiro request nativo,
325.987s foram avaliação do prompt e 7.029s descodificação: atribuir a duração
apenas à velocidade de geração seria um diagnóstico errado.

Estes logs motivaram uma correção local: `token_usage` pode conter `null` em
chamadas interrompidas. A primeira publicação não tratava esse valor no resumo.
O resumo corrigido mantém consumo desconhecido e a estimativa de sessão acrescenta
o tempo de avaliação dos prompts observado, sempre sob os mesmos tetos.
Os testes de regressão incluem ambos os casos. O corpo da PR identifica separadamente
o HEAD remoto e a correção local se a regra nativa impedir a atualização normal.
