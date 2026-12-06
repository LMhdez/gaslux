# Gaslux · Reuse-first

## Checkpoint de 2026-12-06

Baseline verificada: `main` em `d465194770361986a83f3f1c1c19178a6eb58cd8` e
`dev` em `d89f1547c50787e4640164e34bfd1863134e2908`. Trabalho local em
`codex/gaslux-reuse-first`.

### Inventário

- Gaslux nasceu da importação da árvore Libertix `8ed01b7b272f4ee6dc8b436ff6781cbe128c6b7d`
  em `d4d1ed231026713805bda9eae62f5f53442c0401`, com exclusão dos workflows
  de release upstream. Sem ancestral Git comum. A árvore de WPF, motor, PowerShell,
  BootGuardian e runtime live coincide com a do Libertix no SHA importado.
- Hop `ac63adc88ce0536edd53fb9b96043eb872ac3588` tem uma árvore, motor
  PowerShell e UI WinForms próprios, sob licença MIT. Pode servir para extrair
  correções ou testes delimitados. Libertix e Gaslux distribuem código GPL-3.0.
- Comparados refs, árvores, ancestralidade e patches com `git cherry` e
  `git patch-id --stable`. O snapshot explica por que o histórico normalizado
  não identifica equivalência entre os motores Gaslux e Libertix apesar da
  igualdade das árvores. A auditoria encontrou 107 IDs de patch distintos para
  108 commits de branches de forks divergentes na primeira passagem.
- Enumerados 98 PRs abertas e 340 fechadas no Gaslux, 17 PRs e 8 releases no
  Libertix, 7 PRs e 10 releases no Hop. Git confirmou os 98 HEADs abertos e os
  respetivos SHAs de base. O grafo inicial identificou 41 dependências por
  branch de base, 37 com SHA exato e quatro com divergência. Nenhum par
  repetiu o mesmo patch líquido normalizado. Cruzadas ainda 20 PRs com bases
  fora de main/dev e sem pai
  aberto: 18 têm candidatos fechados, dos quais dois aparecem como merged
  (#337 para #342 e #346 para #355). Ambos os merges estão em `dev`, mas os
  HEADs revistos dos pais divergem das bases indicadas. #439 exige identidade
  exata nesse passo, pelo que nenhum replay foi aplicado. A equivalência
  funcional continua pendente.
- Inventários, grafo JSON, diffs de árvores e scripts determinísticos em
  `/workspace/scratch/gaslux-reuse/`. Inspecionados os refs de 12 forks públicos
  diretos de Libertix e 81 de Hop. O fork transitivo AnmolMahajan-sys/hop
  também foi comparado e não apresentou commits candidatos.

### Matriz de reutilização

| Funcionalidade | Estado Gaslux | Fonte | Commit upstream ou candidato | Método | Testes | Estado |
| --- | --- | --- | --- | --- | --- | --- |
| Motor comum, WPF, PowerShell, BIOS/UEFI | Núcleo herdado em `main` | Libertix | `8ed01b7b272f4ee6dc8b436ff6781cbe128c6b7d` | Snapshot original e comparação de blobs | Contratos Python, Windows pendente | Já integrado |
| ISO local e catálogo assinado | Requisito implementado, parágrafo perdido na reescrita | Libertix | `d01a7d8b6e4d5c2b5b204795ed5bff898ae6c273` | Parágrafo recuperado de `README.md` do snapshot | Regressão documental aprovada | Restaurado localmente |
| Mint 22.3 Cinnamon e Zorin 18.1 Core | Rotas existentes no catálogo | Gaslux e Libertix | `d465194770361986a83f3f1c1c19178a6eb58cd8` | Preservar motor comum e adaptadores | Regressões locais; campanha Windows não executada | Funcionalidade existente, aceitação real pendente |
| CachyOS | Experimental e fora do catálogo | Gaslux histórico, Libertix PR #69 | `970449339c2f9e62a89049cc46fcfcb4d3b732b9` | Rever módulos Arch em isolamento e comparar com adaptadores históricos | Fork contém testes; aceitação real pendente | Candidato, altera catálogo e admite fallback por nome de dispositivo |
| Pop!_OS | Contratos e investigação | Gaslux PR #443, branches Pop!_OS | `67059c88c04b96326f16fc9d723a8c120b50e0b3` | Reaproveitar contratos e ligar distinst apenas após evidência | Checks de contrato da PR | Experimental |
| Q4OS | Testes Calamares sem launcher em `main` | Gaslux histórico, pilha #266 → #299 → #318 → #338 → #345 → #351 | `624553397b0a67e60aca8226600a33e606b11459` | Reutilizar launcher e guardas da pilha existente após revisão das dependências | 18 testes aprovados isoladamente com o launcher da #351 | Validação de contrato; sem boot |
| Bazzite | Investigação Atomic e contrato UEFI | Gaslux PR #443 e branches Atomic | `67059c88c04b96326f16fc9d723a8c120b50e0b3` | Reutilizar contrato e verificar caminho Anaconda/bootc para versão pinada | Checks de contrato da PR | Experimental |
| Estado atómico no Windows | Problema de binding PowerShell 5.1 já tratado por backup no mesmo diretório | Hop (comparação), Gaslux | `4980c83b5b0fc2f3bc51d53250d2f352168ccf4e` | Preservar primitivo Gaslux em `Libertix.AtomicFile.psm1` | Pester em Windows pendente | Alternativa descartada |
| CI e autorizações | `dev` já tem workflow WPF/C#/Pester e `main` tem aceitação WPF condicionada | Gaslux | `3d1d54872207d1826770730851f0047fb0ed2729` | Reutilizar `core-source-provenance-offline.yml`, mantendo as verificações PowerShell 5.1 e de resultados do Libertix | API Actions consultada nos cinco HEADs | Por reconciliar |

### PRs prioritárias

| PR | HEAD | Estado observado |
| --- | --- | --- |
| [#446](https://github.com/LMhdez/gaslux/pull/446) | `1556b92f4f3eda7ca2f76655150ee7d1688e57fd` | Draft para `main`, 4 checks aprovados, 46 ignorados. A própria PR documenta o bloqueio do piloto real no merge lab. |
| [#438](https://github.com/LMhdez/gaslux/pull/438) | `5f43e869e0587dd9449ee391b332071231ee9112` | Aberta para `main`, 1 check aprovado, 27 ignorados. |
| [#439](https://github.com/LMhdez/gaslux/pull/439) | `55540002ccd84e47513049b8ba6dc326ed6c44e3` | Draft para `main`, 1 check aprovado, 26 ignorados. Candidato de reconciliação histórica. |
| [#443](https://github.com/LMhdez/gaslux/pull/443) | `67059c88c04b96326f16fc9d723a8c120b50e0b3` | Draft para `dev`, 4 checks aprovados de contratos e evidência de fixtures. |
| [#445](https://github.com/LMhdez/gaslux/pull/445) | `100bbf5e4064908294b25d0927b72ca46922d272` | Draft para `main`, 3 checks aprovados, 50 ignorados. |
| [Safety #26](https://github.com/LMhdez/gaslux-safety-control/pull/26) | Indisponível | 404 na API pública. Git também reportou repositório não encontrado para Safety, merge lab e publisher state. |

A API reportou `mergeable_state=blocked` nas cinco PRs prioritárias.

### Validação e retoma

- API Linux em loopback validada com health, inventário de exemplo e comparação
  byte a byte do catálogo. Auditoria de deployment com zero erros.
- Suite Python de baseline: 1.938 aprovados e 29 falhas. Após recuperar
  o parágrafo: 1.939 aprovados, 28 falhas e 77% de cobertura. Permanecem
  18 falhas ligadas ao launcher Q4OS ausente, seis em verificações do CI herdado
  ausente e quatro do worker isolado. O probe direto do ambiente devolveu
  `ENOSYS` para a consulta da ABI Landlock. Ruff encontrou 666 diagnósticos e
  45 ficheiros por formatar.
- A seleção de first boot, preferências, metadados e regressão documental
  também passou com 84 testes.
- #439: 18 testes de reconciliação e replay passaram no HEAD exportado.
  #443: 21 testes de contrato passaram no HEAD exportado. Q4OS: 18 testes
  passaram com o launcher histórico no HEAD `be3bda9eda2598cff8943af48580112e5922cd7e`
  de #351 numa cópia de ensaio. O PATH do ensaio limitou a execução a Bash e
  utilitários de caminhos e hashes, sem arranque de QEMU.
- Rascunho do ambiente Cloud guardado com `install_script` e `start_skill`.
  Instalação usa Python do Debian e GI do sistema, catálogo APT assinado para
  dependências nativas e lockfile para as restantes dependências Python.
  Publicação e validação numa nova tarefa pendentes.
- Próxima ação: resolver a divergência das bases de #342 e #355 com prova
  exata do intervalo revisto. Em paralelo, rever os guardas da pilha Q4OS #351
  e comparar os módulos CachyOS da PR Libertix #69 com os limites de autoridade
  das branches Gaslux. Manter a seleção de discos do Gaslux.
  Consultados PRs/releases dos forks com alterações relevantes em código ou
  testes. As árvores completas dos HEADs de 11 fontes nativas foram inventariadas,
  incluindo distinst, Calamares, Anaconda, bootc, Bazzite e archiso. Ver
  `native-source-tips.json` e `api/*-tree.json` no diretório de auditoria.
  Falta relacionar os módulos com versões concretas de ISO antes das importações.
- Aceitação real, build WPF/PowerShell e operação independente de Safety
  continuam por demonstrar. O ambiente não tem `/dev/kvm`. Usar laboratórios
  descartáveis autorizados conforme `PUBLIC-COMPUTE-ONLY-01`.

## Continuação · validação cruzada e CI Windows

- Integrator local: reaproveitada a verificação de resultados TRX de Libertix
  `8ed01b7b272f4ee6dc8b436ff6781cbe128c6b7d` através de
  `auto_tests/app/scripts/assert_vstest_results.ps1`, já presente com o mesmo
  blob em `main` e `dev`. O job Windows preserva a compilação, o HEAD exato,
  `--no-restore --no-build` e o código de saída do runner. Um diretório único
  por execução evita que um relatório antigo satisfaça o gate. A verificação
  recusa zero testes, resultados incompletos e resultados fora de `Passed`.
- Validação local do Integrator: 68 testes e 21 subtestes passaram. Comparação
  estrutural do YAML confirmou que só o passo de regressão C# foi alterado
  e que o job mantém `contents: read`. Execução do workflow no runner Windows
  pendente. A alteração está na branch de trabalho local.
- `dev` em `d89f1547c50787e4640164e34bfd1863134e2908`: 104 testes passaram
  nos módulos de preflight de laboratório, Q4OS, Pop!_OS, Bazzite, assinatura,
  handoff e auditoria de destino. Em #351, 40 testes adicionais passaram na
  política Calamares e nos validadores visuais, com fixtures e sem arrancar QEMU.
- Divergências a resolver antes de reaproveitar os perfis de #443 como
  autoridade: a configuração Q4OS verificada lê `ID=debian` e exige marcador
  de versão separado ligado à ISO, enquanto o perfil aceita `debian` por si.
  O diagnóstico Bazzite verifica a edição, o instalador Atomic e Btrfs, além
  da identidade base Fedora. Pop!_OS exige variante e flags de encriptação
  do disco partilhado. Preservar esses gates e usar os perfis como metadados
  descritivos até existir ligação autenticada à imagem e à transação.
- A API Actions confirmou conclusão verde dos runs CachyOS #44563479551 e
  #44571015093, Zorin #44582546627 e Q4OS #44641233701, e falha nos runs
  Mint #44572398014, Pop!_OS #44561473570 e Bazzite #44576081171.
  As sete listagens atuais de artefactos retornaram zero registos. Os estados
  dos runs foram confirmados, mas os manifestos e os resultados detalhados
  citados no histórico continuam sem verificação independente.
- Verificação adicional do workflow local: actionlint v1.7.7 passou a validação
  de YAML e expressões, com verificadores externos ShellCheck e Pyflakes
  desativados. A suite específica do Integrator passou com 35 testes e
  14 subtestes. O teste em runner Windows permanece pendente.

## Preservação da sessão

- Inventários, grafo de PRs, refs e IDs Git, comparações por patch e por árvore,
  scripts de auditoria, resumos de testes e metadados públicos selecionados
  estão versionados em [docs/audit/gaslux-reuse-first](docs/audit/gaslux-reuse-first/README.md).
  Os caminhos anteriores em `/workspace/scratch/gaslux-reuse/` descrevem a
  recolha original. A retoma do trabalho usa a cópia versionada.
- A branch contém a correção documental e o reforço TRX, com teste de contrato.
  Permanecem pendentes o runner Windows, a aceitação real em VMs e a revisão
  independente de Safety. As próximas ações técnicas estão acima.

## GASLUX-AUTONOMY-UNLOCK-01 · 2026-12-06

Retoma confirmada em `b918da9bcf8a1864ebddf600bc433e1f0911e5be`.
Os inventários anteriores foram reaproveitados. Os refs de produção e de dev
continuavam em `d4651947` e `d89f1547` na verificação final.

- [PR #447](https://github.com/LMhdez/gaslux/pull/447), HEAD `91df6f62`,
  prepara a integração experimental em dev. Os seis jobs passaram, incluindo
  [WPF, TRX de C# e Pester](https://github.com/LMhdez/gaslux/actions/runs/47699837031),
  os três checks atuais de recuperação Windows e o
  [novo gate offline](https://github.com/LMhdez/gaslux/actions/runs/47699837146).
  A API confirma `mergeStateStatus=BLOCKED`.
- [PR #449](https://github.com/LMhdez/gaslux/pull/449), HEAD `a2f2b80e`,
  propõe apenas o controlo de infraestrutura CLOCK na branch predefinida.
  `publisher_contracts` e `adversarial_contracts` passaram. A PR permanece
  em draft. Lifecycle compara as árvores reais e Factory aplica deltas
  históricos verificados antes de o Publisher App abrir a PR. Integrator
  usa o token Actions, revê checks do HEAD e base exatos e só aceita o ruleset
  técnico de dev. Os jobs operacionais ainda não correram no GitHub.
- O ensaio negativo [#448](https://github.com/LMhdez/gaslux/pull/448),
  HEAD `ef475468`, introduziu uma recusa deliberada no fixture Q4OS. O
  [gate offline](https://github.com/LMhdez/gaslux/actions/runs/47700044703)
  devolveu 1 falha e 397 testes aprovados. A PR foi encerrada pelo agente
  sem merge. O teste unitário do Integrator confirma que CI falhada não gera
  chamada de merge. O ensaio ainda não demonstra uma rejeição autónoma
  pelo workflow ativo.
- Aplicados em cópia descartável os deltas exatos de #444 (`5a182fe8`) e
  #440 (`938189d0`), sem ISO Windows ou escrita em discos físicos. 412 testes
  passaram. Lifecycle consultou a API real de GitHub e encontrou ambos
  aplicáveis a `dev@d89f1547`. Passaram 172 regressões anteriores dos agentes
  e 5 testes da autonomia experimental. YAML verificado com actionlint.
- O ruleset ativo [28107915](https://github.com/LMhdez/gaslux/settings/rules/28107915)
  aplica-se exclusivamente a dev. Ainda exige duas aprovações, aprovação do
  último push e `gaslux-dev/safety-v1` e `gaslux-dev/owner-v1`. O GitHub exige
  permissão de repositório Administration write para a edição. O terminal
  autenticado como Dinisiho recebe 403 nos endpoints administrativos.
  A ligação de LMhdez só expõe leitura de rulesets. O navegador Cloud
  devolveu erro de inicialização. As opções de produção não foram alteradas.
- O ambiente Publisher existente permite exatamente `main`. Os três
  repositórios auxiliares continuam privados e foram consultados apenas
  pela ligação GitHub autorizada quando disponível. Permanecem em vigor as
  dependências da rotina antiga de produção. Nenhuma credencial, publicação
  de imagem privada ou mudança de proteção de produção foi necessária.

### Retoma P0

Aplicar apenas ao ruleset 28107915 os ajustes documentados na
[PR #449](https://github.com/LMhdez/gaslux/pull/449). Manter PR obrigatória,
proibição de exclusão e force-push e atualização estrita da base. Trocar
os dois checks de autoridade pelos checks `gaslux-dev-offline` e
`windows-wpf-build`, ambos da GitHub Actions (app 15368), preservando os
três checks atuais. Configurar zero aprovações e retirar a exigência de
aprovação do último push. Integrar #447 e instalar a definição CLOCK de
#449 pelo processo de infraestrutura protegido em main. Confirmar
`GASLUX_PRODUCTION_MERGE_ENABLED=false`, habilitar
`GASLUX_DEV_AUTONOMY_ENABLED=true`, verificar App Publisher e observar
as duas PRs funcionais geradas, os seus checks e o merge/encerramento
automático. Repetir o controlo negativo com o Integrator ativo.

O P0 ainda não foi demonstrado. A fila inicial implementa replay
determinístico de dois patches. A reparação genérica de falhas, a
reconciliação histórica ampla e a aceitação funcional das seis distribuições
continuam pendentes.

### Retoma local · 2026-12-06

- O GitHub CLI local, autenticado como `LMhdez`, confirmou acesso de
  administrador. O ruleset `28107915`, exclusivo de `dev`, foi atualizado
  para zero aprovações e sem aprovação do último push. Os cinco checks
  técnicos da GitHub Actions são obrigatórios. A atualização estrita da
  base, a PR obrigatória e as proteções contra exclusão e force-push
  foram preservadas.
- A [PR #447](https://github.com/LMhdez/gaslux/pull/447) passou os seis jobs
  do GitHub Actions e foi integrada pela conta `LMhdez`, através do endpoint
  normal da PR, em `481186c32d99b8569e29c618190bfc273085558a`.
  Este foi o bootstrap de CI e política. A prova de integração autónoma
  continua pendente.
- Na revisão `a2f2b80e` da [PR #449](https://github.com/LMhdez/gaslux/pull/449),
  os cinco testes de unidade passaram no Windows local. A consulta de leitura
  ao GitHub confirmou que `policy_ready()` aceita as regras ativas de `dev`
  e que ambas as receitas, Q4OS #444 e CachyOS #440, estão prontas sobre
  `dev@481186c3`. O controlo negativo observado continua a ser a PR #448
  e o teste de unidade do Integrator. Falta a rejeição pelo CLOCK ativo.
- `main` continua em `d465194770361986a83f3f1c1c19178a6eb58cd8`.
  A PR #449 aguarda o check `gaslux-main/infrastructure-v1` emitido pela
  App `5952630` para o HEAD exato. O ruleset `28259383` reserva a integração
  via PR à App `5955361`. O controlador protegido existente está desativado
  e os seus contratos são limitados a sucessores com revisão fixada.
  A credencial auditada na branch de infraestrutura foi exercitada apenas
  em modo de leitura. `GASLUX_PRODUCTION_MERGE_ENABLED=false` e a pausa de
  produção continuam em vigor. Falta uma via de instalação do CLOCK que
  cumpra as proteções existentes de `main`, ou uma via de execução
  experimental autorizada separadamente de `main`.

### Preparação da integração do CLOCK · 2026-12-06

- A [PR #449](https://github.com/LMhdez/gaslux/pull/449) está pronta para
  revisão. HEAD `de9450589e994566585520e1e5c0a16370aa7d12`, base
  `d465194770361986a83f3f1c1c19178a6eb58cd8`, composição de teste
  `b7cd4f3246e473dac880427e0ccdb1862f8ff77e`, árvore
  `dd3a6e011ebd39bcf7c0db60bd9de6e3d8865a30`.
  [publisher_contracts](https://github.com/LMhdez/gaslux/actions/runs/47704642265/job/146256265756)
  e [adversarial_contracts](https://github.com/LMhdez/gaslux/actions/runs/47704642268/job/146256266186)
  passaram no HEAD exato.
- Corrigida a espera indefinida do Integrator quando a API de Actions
  devolve `pull_requests: []`. Verifica workflow, evento, repositórios,
  branch, SHA, data, tentativa e jobs, mantendo a validação do delta exato,
  base atual e regras estritas do GitHub. Sete testes passaram. A leitura
  da API real classificou #447 como `passed` e #448 como `failed`.
- Operação pendente para o responsável pelas Apps existentes: admitir o
  tuplo exato de #449 no controlador protegido de infraestrutura, cuja
  versão implantada está desativada e só admite o sucessor revisto #438.
  O verificador da App `5952630` deve produzir o resultado real
  `gaslux-main/infrastructure-v1` para esse HEAD. Após sucesso, executar o
  merge pela App `5955361`, com o SHA esperado e todos os rulesets ativos.
  O `gh` autenticado como `LMhdez` tem Administração do repositório, e a
  regra de atualização de `main` só admite a App de integração via PR.
  `GASLUX_PRODUCTION_MERGE_ENABLED=false` e a variável de autonomia dev
  continua por definir. Só ativar e despachar `role=auto` depois da instalação.
- A branch [codex/gaslux-dev-replay-recovery](https://github.com/LMhdez/gaslux/tree/codex/gaslux-dev-replay-recovery)
  em `b6cc598f11b4b72f7351a590df90e306a9c314c8` recupera replays com parte
  do delta já presente em dev. Publica apenas os ficheiros restantes cujo
  conteúdo ainda corresponde à pré-imagem revista. Dez testes passaram.
  Uma comparação dos deltas exatos de #342 e #355 contra `dev@481186c3`
  encontrou divergências reais em ambas. As branches originais e as PRs
  históricas foram preservadas. A resolução semântica dessas divergências,
  a descoberta geral de fontes e os ciclos reais continuam pendentes.

### CLOCK instalado e dois ciclos reais · 2026-12-06

- A conta `LMhdez` integrou a [PR #449](https://github.com/LMhdez/gaslux/pull/449)
  em `main@919779e8d876312224d06b451e7d6b374d54e4b0` através da exceção
  temporária autorizada pelo Owner. A exceção era só via PR e aplicava-se
  apenas a `LMhdez` nos rulesets `28259343` e `28259383`. Ambos voltaram
  ao conteúdo original após a operação. O GitHub registou a
  [avaliação 5613059220](https://api.github.com/repos/LMhdez/gaslux/rulesets/rule-suites/5613059220),
  incluindo a aprovação das quatro regras de `28152434`. Nenhum estado
  `gaslux-main/infrastructure-v1` foi publicado para a #449.
- `GASLUX_DEV_AUTONOMY_ENABLED=true`; `GASLUX_PRODUCTION_MERGE_ENABLED=false`.
  O primeiro despacho correu em `main@919779e8` em runners públicos standard.
  A App `gaslux-autonomous-publisher[bot]` criou a PR Q4OS
  [#450](https://github.com/LMhdez/gaslux/pull/450) a partir da receita #444,
  HEAD `8ee76aea` ([Factory](https://github.com/LMhdez/gaslux/actions/runs/47705668771/job/146259647964)).
  Os cinco checks técnicos passaram. O Integrator `github-actions[bot]`
  integrou e encerrou a PR em `dev@6dd44f3c`
  ([run](https://github.com/LMhdez/gaslux/actions/runs/47706360732/job/146261762479)).
- No mesmo ciclo a Factory publicou a PR CachyOS
  [#453](https://github.com/LMhdez/gaslux/pull/453) a partir de #440,
  HEAD `119782a4` ([Factory](https://github.com/LMhdez/gaslux/actions/runs/47706360732/job/146261870326)).
  Os cinco checks técnicos passaram. O Integrator integrou e encerrou a PR
  em `dev@78f6c9260c518f21121e1bcddb52fc4d1eecde25`
  ([run](https://github.com/LMhdez/gaslux/actions/runs/47706931653/job/146263568004)).
- A PR CachyOS sobre a base antiga [#451](https://github.com/LMhdez/gaslux/pull/451)
  foi encerrada automaticamente como redundante, após a comparação do delta
  integral com `dev` ([run](https://github.com/LMhdez/gaslux/actions/runs/47707030314/job/146263868725)).
  Os ciclos observados foram antecipados com `workflow_dispatch`. A publicação,
  os checks, os merges e os encerramentos foram executados pelo GitHub Actions
  e pelas Apps existentes, sem aprovação individual em dev. A recorrência por
  cron após a instalação ainda não foi observada nesta campanha.
- A [PR #452](https://github.com/LMhdez/gaslux/pull/452) prepara uma melhoria
  do CLOCK existente que reage ao fim de CI, descobre referências de código
  e dependências para as seis distribuições e recupera replays parciais.
  As dez referências externas foram verificadas no GitHub. Passaram 28 testes
  locais e `adversarial_contracts` e `publisher_contracts` no head preparado.
  A importação automática de novos repositórios e a resolução semântica de
  conflitos continuam pendentes.
- A [PR #454](https://github.com/LMhdez/gaslux/pull/454) recuperou os casos
  extremos de orçamento e de erro de leitura da #355 no teste corrente.
  O [ensaio canónico](https://github.com/LMhdez/gaslux/actions/runs/47707083717)
  executou também o ficheiro independente original de #355 sobre a composição
  atual. A #454 passou os cinco checks de dev e foi integrada em `28ff2547`.
  A #355 foi encerrada como substituída, com o HEAD histórico e as três
  mensagens preservados. Os testes de cabeçalho, capacidade e alocação de
  #342 já constam da composição de #356, mas #342 permanece aberta enquanto
  a equivalência do restante delta continuar por validar.
- A [PR #455](https://github.com/LMhdez/gaslux/pull/455) atualizou o laboratório
  existente para Q4OS 6.11 r1 e aplicou o guard de pré-escrita de #444 aos
  bytes oficiais fixados por SHA-256. Após diagnosticar a falta de enumeração
  do CD-ROM pelo GRUB, reaproveitou a montagem virtio de leitura. O novo
  [ensaio](https://github.com/LMhdez/gaslux/actions/runs/47707709687/job/146265960408)
  chegou ao login do sistema live em QEMU/OVMF. O mesmo HEAD passou os
  ensaios [Mint 22.3](https://github.com/LMhdez/gaslux/actions/runs/47707709716/job/146265959658)
  e [Zorin 18.1](https://github.com/LMhdez/gaslux/actions/runs/47707709729/job/146266058429)
  e os cinco checks obrigatórios de dev. A PR foi integrada em
  `dev@185320aae5def2c478013ec0caff122667075e71`.
- Bazzite passou o [ensaio sintético de assinatura ISO](https://github.com/LMhdez/gaslux/actions/runs/47707728132)
  sobre `dev@28ff2547`. Os contratos de mídia Pop!_OS e Bazzite integram a
  [validação de leitura](https://github.com/LMhdez/gaslux/actions/runs/47706457380)
  executada na PR CachyOS. As provas ficam limitadas a contratos, preflight
  e arranque live descartável. Continuam pendentes instalação, Windows
  dual boot, atualizações e rollback das seis distribuições. O controlo
  negativo de CI #448 e os testes do Integrator permanecem preservados.

## GASLUX-AUTONOMY-COMPLETE-02 · 2026-12-06 UTC

- A [PR #452](https://github.com/LMhdez/gaslux/pull/452), HEAD autorizado
  `9c7722abf087b004ba1642ceb9b8f9e0cf3ea218`, foi integrada em
  `main@0ae0d4588ee1fbb2003e76368db3eb35a133c123`. `publisher_contracts`
  e `adversarial_contracts` passaram. A exceção temporária e exclusiva
  de PR para `LMhdez` nos rulesets 28259343 e 28259383 foi reposta após
  o merge. O [registo GitHub 5613458760](https://api.github.com/repos/LMhdez/gaslux/rulesets/rule-suites/5613458760)
  documenta a operação. O ruleset técnico 28152434 permaneceu ativo.
- A fila ativa agora descobre PRs do próprio repositório, usando o ancestral
  Git e os blobs exatos. O primeiro escopo cobre diagnósticos de capacidades
  e os seus testes. Mantém o código de despacho idêntico, exige licença Git
  inalterada, confina os ficheiros e requer o teste no check obrigatório.
  As refs existentes limitam replays do mesmo HEAD a três bases enquanto
  preservadas. Falhas registam workflow, run, tentativa e veredito. Uma PR
  histórica sem discussão só pode fechar após provar identidade de HEAD e
  que os seus blobs foram integrados na íntegra.
- A [PR #456](https://github.com/LMhdez/gaslux/pull/456) acrescentou a suite
  de capacidades ao check `gaslux-dev-offline`. Passaram os cinco checks
  obrigatórios e o merge ficou em `dev@a641438b110303a50bf7352e8b03c5065192d9ab`.
- A consulta de leitura da API descobriu a #442 sem a fixar no código.
  HEAD `314e259a6222b3a08a80999c4793834f12ae4816`, base compatível
  `a641438b110303a50bf7352e8b03c5065192d9ab`. O teste obrigatório já
  está presente. Em checkout descartável, o delta exato passou 18 testes.
  Ainda falta a publicação e o merge automáticos pelo CLOCK. Nenhum
  `workflow_dispatch` foi usado nesta campanha. O último cron observado
  era anterior à instalação, [run 47700283292](https://github.com/LMhdez/gaslux/actions/runs/47700283292).
- A [PR #457](https://github.com/LMhdez/gaslux/pull/457), HEAD `eacf7521`,
  retira as duas tarefas fixas da demonstração e prepara pesquisa incremental
  pública com a base fixada, IDs Git, digest de delta e licença do commit.
  Passaram 34 testes locais e os dois checks do CLOCK. A consulta pública
  sem credenciais validou um delta real em Libertix de `55675578` a `8ed01b7b`,
  com o blob `f288702d2fa16d3cdf0035b15a9fcbc552cd88e7` identificado como
  GPL-3.0. As pontas configuradas de Libertix, Hop, o fork CachyOS e bootc
  coincidiam com o inventário. A descoberta externa ainda produz pistas.
  Continuam pendentes a importação externa executável, as decisões de
  licença por ficheiro, a adaptação de interfaces, a correção de falhas de
  código e a conclusão funcional das seis distribuições.
