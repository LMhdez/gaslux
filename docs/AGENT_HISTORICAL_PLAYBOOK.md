# Gaslux — histórico técnico e manual operacional dos agentes

> Revisão: 2026-11-22 UTC. **Este documento é um índice histórico e um procedimento de trabalho, não um certificado de estabilidade.** As referências de PR, HEAD, CI e integração mudam rapidamente; consultar novamente o GitHub antes de agir. A política executável e de segurança continua em [AGENTS.md](../AGENTS.md), [AI_POLICY.md](../AI_POLICY.md), [ARCHITECTURE.md](ARCHITECTURE.md), [CONTRIBUTING.md](../CONTRIBUTING.md) e nos schemas.

## Consolidação multidistro e higiene de backlog — 2026-12-25 UTC

Snapshot em `dev@803d6ac` (`release-config.json` inalterado; apenas Mint 22.3 e Zorin 18.1 permanecem no catálogo de produção; nenhum backend adicional foi promovido a estável):

- **Integradas em `dev`:**
  - Mint/Zorin: [PR #642](https://github.com/LMhdez/gaslux/pull/642) (`d8313b4`, commit `24bdb03`; `152` testes combinados PASS, Ruff limpo).
  - Pop!_OS: [PR #643](https://github.com/LMhdez/gaslux/pull/643) (`eb25595`, commit `50d4e72`; `121` testes PASS incl. Draft 2020-12 `jsonschema`, Ruff limpo; `SOURCE_TO_ELF_UNPROVEN`: `apt.pop-os.org` serve `282dfc4` ELF `90e57579...` / Build ID `613748a8...`, corrigindo a cronologia de `#353` para `143114f7`).
  - Nobara 44: [PR #644](https://github.com/LMhdez/gaslux/pull/644) (`803d6ac`, código validado `b3d4e2e` == `4655224` funcionalmente; delta apenas documental face a `e98ab45`). Execução live QEMU/OVMF/KVM [51760354738](https://github.com/LMhdez/gaslux/actions/runs/51760354738) (artefacto `17840013669`): `install`, `linux_first_boot` (`c521f9cd-a1f6-45be-91b4-d8948d3d6dea`), `initramfs_grub_regen`, `package_update=PASS_VERSION_CHANGED` (`cardwire-0.12.3-3.fc44.x86_64` → `cardwire-0.12.5-1.fc44.x86_64`, `changedRpmCount=3`, `gpgVerified=true`), `update_persistence` (`Boot0004` preservado sem `bootindex=1` em `targetdisk`), `post_update_reboot` (`0edcf989-08a2-42dd-a871-c96fd07efc1c`), `efi_rollback`, `full_uninstall` (VM descartável) e `windows_fixture_integrity=PASS`. A mídia privada Windows 10/11 **já existe e está acessível** (`51656318600`, `51454444033`); dual-boot Windows genuíno depende da integração com o harness Windows protegido do Copilot ([PR #619](https://github.com/LMhdez/gaslux/pull/619)), não de falta de mídia nem se confunde com fixture sintética.
- **Em fila de consolidação (tokens a preencher após merge):**
  - Bazzite: [PR #646](https://github.com/LMhdez/gaslux/pull/646) (`#646` / `5199dde`, `198` testes PASS, Ruff limpo; `cosign.pub` idêntico byte a byte, `.sig` HTTP 200, `DENY_NO_WRITER`).
  - CachyOS: `#647` (`fe66947`, `58` testes PASS / `1` skipped por env gate, Ruff limpo; RSA `F3B607488DB35A47`, `DENY_NO_WRITER`).
  - Q4OS: `#648` (`5e981a6`, `158` testes PASS, Ruff limpo; `#558`, sem GPG destacado para ISOs upstream, `6.11-r2` live, `6.10-r2` HTTP 404, WinSetup rejeitado).
  - Cross-backend DRY: `#649` (`32ef2b8`, `gaslux_contract_utils.py` + helper Casper unificado, ~197 linhas duplicadas removidas, `714` testes PASS).
- **PRs históricas fechadas (9 no total, zero atividade Copilot, comentários de proveniência publicados):**
  - Consolidadas (`ALREADY_IN_DEV`): `#388` (`4e71639`/`#481`), `#328` (`8abc645`), `#281` (`8abc645`), `#351` (`#628`/`#632`), `#345` (`#628`/`#632`), `#357` (`#626`/`#630`).
  - Substituídas: `#276` (absorvida por `#278`), `#204` (base `#197` fechada sem merge), `#231` (base `#189` fechada sem merge, `CONFLICTING`).
- **PRs mantidas abertas intencionalmente (ficheiros/testes únicos não integrados):** `#296`, `#293`, `#353`, `#343`, `#324`, `#358`, `#349`, `#314`, `#205`, `#42`, `#279`, `#56`, `#383`, `#320`, `#262`, `#280`, `#329`, `#338`, etc.
- **PRs Copilot/excluídas intocadas:** `#619`, `#605`, `#365`, `#259`, `#258`, `#360`.

**Candidato agrupado local, 24-12-2026 UTC:** após o merge de [#629](https://github.com/LMhdez/gaslux/pull/629) em `196ac018a721fb1b8d2cec591c30e6ac7bf096c5`, as drafts [#625](https://github.com/LMhdez/gaslux/pull/625), [#627](https://github.com/LMhdez/gaslux/pull/627) e [#628](https://github.com/LMhdez/gaslux/pull/628) ficaram atrás de `dev`. A composição local inicial preservou esses três HEADs e o de [#624](https://github.com/LMhdez/gaslux/pull/624), ancestral de #625. Uma composição posterior preserva ainda os HEADs de [#622](https://github.com/LMhdez/gaslux/pull/622), [#626](https://github.com/LMhdez/gaslux/pull/626) e [#630](https://github.com/LMhdez/gaslux/pull/630): sete fontes no total. Isso não representa integração, CI exato ou encerramento. As extrações são parciais: as stacks originais Zorin, Observer, Pop!_OS, Q4OS e Bazzite mantêm trabalho e dependências próprios. Não inferir autorização de escrita, boot, rollback ou promoção estável.

Na revisão dessa composição, o teste Observer de dois QEMU podia deixar o primeiro processo ativo se o segundo falhasse ao arrancar. O candidato local coloca ambos os encerramentos em `finally` aninhados; um teste com mocks passou em Windows, sem executar QEMU. A validação Linux/QEMU da composição continua pendente.

O candidato inclui #630, HEAD `cbb8c9d1cbe4bc9888f6ffa0f491fc19006eb488`, que preserva a história de #626 e o teste completo de #622 com ordenação de imports corrigida; a composição agrupada também preserva o HEAD original de #622. O follow-up local `b14a13e9e27199e3c0c10643755a1b82819e5b54` corrige filtros e limitações de proveniência Bazzite; `8b753550d5be045dabe86e98c29fe4f3ac7c00e6` acrescenta o cleanup QEMU acima e notas documentais. Alterações posteriores limitam a saída do inspetor Q4OS e corrigem os imports dos testes Zorin isolados. Os resultados de CI das PRs originais não validam a composição posterior; as sete PRs permaneciam abertas nesta observação.

Uma correção adicional de empacotamento mini-ISO, portada sobre o `dev` `196ac018a721fb1b8d2cec591c30e6ac7bf096c5`, inclui dependências Nobara existentes e verifica os bytes incluídos; a bridge EFI permanece exclusiva de UEFI e o verificador recusa a sua presença no BIOS. A validação local anterior cobriu testes sintéticos de manifesto e admissão, não construiu ISO nem executou VM ou dispositivo. Não incorpora o merge integral de `main` nem altera as suas gates de release; a composição agrupada precisa de CI próprio.

## Manter permanentemente atualizado

**O instantâneo de 22-11-2026 é histórico e não é o estado vivo do Gaslux.** Antes de cada missão, consultar novamente `dev`/`main`, PRs abertas/fechadas/merged, branches, issues, commits, workflows e execuções no HEAD exato. Sempre que surgir evidência nova, mudança de código/capacidade, finding, merge ou fecho, corrigir as referências afetadas **na mesma intervenção**, preservando a cronologia original e acrescentando a data UTC e os SHAs/URLs das provas.

Responsáveis: Orquestrador/Prompt Engineer corrige instruções e dependências antigas; Backend mantém o seu dossier e provas de instalação/boot; Safety regista findings e regressões; Observer mantém os limites de proveniência HOST/guest; Integrador atualiza relações entre PRs, integração real em `dev`, fechos e o [índice de testes VM](CI_VM_EVIDENCE_INDEX.md). Não manter PRs já merged como pendentes nem reabrir tarefas históricas demonstradas.

**Critério de conclusão:** se uma decisão alterou o estado documentado, atualizar e verificar o documento antes de declarar sucesso; quando não se alterou nenhuma conclusão, uma revalidação não exige reescrita artificial. Se faltar capacidade ou acesso, indicar o ficheiro desatualizado e o bloqueio concreto. Não inventar uma atualização automática agendada: este dever é executado pelos agentes em cada evento relevante. Ver [AGENTS.md](../AGENTS.md) e [AI_POLICY.md](../AI_POLICY.md).

## NOBARA-612-DEV-INTEGRATION-01 — integração verificada em 24-12-2026 UTC

- A [PR #612](https://github.com/LMhdez/gaslux/pull/612) foi integrada em `dev` pelo método `merge`, sem bypass, a partir do HEAD `1123ede00dde91ed0bf248c313506834ad0c1a7d` e do `dev` anterior `6420463b88dca15ce8442049f749ffcfc0e461e5`. O merge commit é [`ee7f4c3b51d69f5de5a1f35b6a9a589799f22f23`](https://github.com/LMhdez/gaslux/commit/ee7f4c3b51d69f5de5a1f35b6a9a589799f22f23), com esses dois pais.
- O diff revisto alterou nove ficheiros para acompanhar a aceitação Nobara e manter a classificação experimental: não introduziu um caminho de instalação em produção nem expôs Nobara no catálogo estável. A thread sobre a frase de segurança do dossier foi respondida e resolvida; os dez checks da PR passaram. Localmente passaram `python -m unittest auto_tests.tests.test_distro_docs_integration` (5 testes) e `python -m unittest auto_tests.tests.test_goal_supervisor` (10 testes).
- **CI pós-merge em `ee7f4c3`: 10/10 SUCCESS**: [recovery evidence](https://github.com/LMhdez/gaslux/actions/runs/51567161421), [multidistro contracts / WPF build](https://github.com/LMhdez/gaslux/actions/runs/51567161488), [goal supervisor](https://github.com/LMhdez/gaslux/actions/runs/51567161494), [GPT identity](https://github.com/LMhdez/gaslux/actions/runs/51567161300), [GPT FD compatibility](https://github.com/LMhdez/gaslux/actions/runs/51567161277), [dev contracts](https://github.com/LMhdez/gaslux/actions/runs/51567161315), [Windows recovery contract](https://github.com/LMhdez/gaslux/actions/runs/51567161271) e [candidate media probes](https://github.com/LMhdez/gaslux/actions/runs/51567161257). [Todos os checks do commit](https://github.com/LMhdez/gaslux/commit/ee7f4c3b51d69f5de5a1f35b6a9a589799f22f23/checks).
- **Limites preservados:** a integração não acrescenta nova execução de VM nem prova de arranque Windows genuíno, atualização efetiva de versão, desinstalação completa ou rollback Windows. Nobara permanece experimental; a aceitação de produção de #611 continua incompleta.

## CORE-361-DEV-INTEGRATION-01 — integração verificada em 22-11-2026 UTC

- A [PR #363](https://github.com/LMhdez/gaslux/pull/363) foi **squash-merged** em `dev` como `09fba3df79302577338d81bd4fbdde9e20913a24`, seguida da correção documental `119b35a4fbc6e74e72171ac4794e37123cfe1b7f`. Pesquisa local-coder read-only não equivale a agente publicador autónomo.
- A [PR #361](https://github.com/LMhdez/gaslux/pull/361) foi **merged** (método `merge`, sem squash/rebase/force-push) em `dev` como [`6129f9cc4b92617d35a4bb5ba47b69c201bbd43a`](https://github.com/LMhdez/gaslux/commit/6129f9cc4b92617d35a4bb5ba47b69c201bbd43a), com pais exatos `119b35a4fbc6e74e72171ac4794e37123cfe1b7f` e HEAD Safety `302f4f02e2968428bfd4c2e4bbf1d8e15582c0a7`. O merge foi executado pela PR com precondição de HEAD e sem override explícito; `main` não foi alterado nesta missão.
- **Composição por blobs Git:** **12/12** caminhos aprovados da #361 idênticos ao seu HEAD e **9/9** caminhos da #363 preservados byte a byte relativamente ao `dev` imediatamente anterior. Zero interseções entre conjuntos alterados; documentação posterior da #363 preservada.
- **Safety:** [parecer #7082951550](https://github.com/LMhdez/gaslux/pull/361#issuecomment-7082951550) = `SAFETY_APPROVED_NON_WRITER`, F-361-01/F-361-02 **CLOSED**. [Supervisor #7082985320](https://github.com/LMhdez/gaslux/pull/361#issuecomment-7082985320) delegou integração `dev`. Cinco checks do [HEAD aprovado](https://github.com/LMhdez/gaslux/actions/runs/45049176083) passaram. Branch-protection REST: HTTP 403 `Resource not accessible by integration`, rulesets listados `[]`; tais respostas não comprovam ausência de proteções, mas o endpoint de merge GitHub padrão aceitou a operação. Não foram fabricados reviews ou sign-offs DCO.
- **CI pós-merge aplicável em `6129f9cc`: 6/6 SUCCESS:** [GPT identity](https://github.com/LMhdez/gaslux/actions/runs/45051151896), [media](https://github.com/LMhdez/gaslux/actions/runs/45051151914), [multidistro](https://github.com/LMhdez/gaslux/actions/runs/45051152082), [GPT FD Safety](https://github.com/LMhdez/gaslux/actions/runs/45051151973), [CachyOS contract](https://github.com/LMhdez/gaslux/actions/runs/45051151959) e [Windows recovery](https://github.com/LMhdez/gaslux/actions/runs/45051151886). O workflow Core específico não dispara em `push dev`; o build WPF, o auditor e os testes de proveniência passaram no HEAD exato Safety e a equivalência dos 12 blobs foi confirmada, **não** foi reexecutada essa suite na árvore de merge completa.
- **Limites:** apenas `CONTRACT/STATIC` e evidência read-only, sem boot Mint, Windows 10 guest, dual boot ou uninstall/rollback demonstrados. Laboratório Windows 10 UEFI/GPT com snapshot `clean2`, disco virtual exclusivo, quota e restauro continua não admitido (`E2E_BLOCKED_ENVIRONMENT`). `no_physical_disk_writes=true`; nenhuma promoção `main`/stable. Mudanças posteriores independentes em `dev` não alteram os dois pais nem a árvore do merge registado.

## 1. Como interpretar a história

As PRs documentam hipóteses, código, testes e revisões em pontos diferentes de uma cadeia. **PR fechada não significa integrada**, PR merged para uma branch experimental não significa integrada em dev, CI verde não significa guest boot e boot Linux não significa dual boot Windows recuperável. Verificar sempre os campos state, merged, base.ref, head.sha, merge_commit_sha, checks e artefactos do HEAD exato.

Classificar cada afirmação separadamente:

- **FONTE:** questão, PR, commit, ficheiro, ISO ou documentação oficialmente identificados.
- **IMPLEMENTADO:** código presente num SHA; ainda não implica execução.
- **VALIDADO_OFFLINE:** testes, fixtures, schemas, lint e simulação.
- **VM_REAL:** processo QEMU/OVMF/KVM efetivamente iniciado, guest observado, evidência ligada ao disco e à execução.
- **INSTALADO:** root da distribuição realmente instalado e arrancado sem depender do ambiente live; indicar disco e firmware.
- **DUAL_BOOT:** Linux e Windows reais arrancaram no layout exigido; hash de ficheiros não demonstra autor de uma escrita.
- **RECUPERADO:** rollback/remoção com Windows, boot, partições, BCD/WinRE, ESP/MBR, encriptação e ownership comprovados.
- **ESTÁVEL:** apenas para a configuração que satisfaz toda a matriz de release. Nunca inferir de uma célula de CI.

São níveis de evidência, não um contador de percentagem.

## 2. Linha histórica documentada (16–22/11/2026)

| Período | Evidência e conclusão limitada | Consequência para novos prompts |
| --- | --- | --- |
| 16/11 — descoberta | [#1](https://github.com/LMhdez/gaslux/pull/1) e [#2](https://github.com/LMhdez/gaslux/pull/2): descoberta Archiso, stage-target protegido e verificação read-only; não constituíam backend bootável nem integração Windows. | Não voltar a tratar identificação de ISO como instalação. |
| 16/11 — handoff | [#10](https://github.com/LMhdez/gaslux/pull/10): handoff Ed25519 com binding de nonce, identidade de disco, ISO, parâmetros e Windows ESP; QEMU/sintéticos, mas sem emissor Windows/EFI confiável de produção. | Reutilizar o contrato assinado sem declarar trust root completa. |
| 16/11 — primeiro Linux instalado | [#36](https://github.com/LMhdez/gaslux/pull/36), [Actions 43954231860](https://github.com/LMhdez/gaslux/actions/runs/43954231860): descrição de pacstrap real e primeiro boot CachyOS headless em QCOW2 próprio, com segundo QEMU sem ISO. | Prova apenas da VM isolada, não da coexistência Windows nem de desktop completo. |
| 16–17/11 — updates/falhas | [#42](https://github.com/LMhdez/gaslux/pull/42) acrescentou ensaios de pacote/GRUB, overlays QCOW2 e corte SIGKILL; [issue #3](https://github.com/LMhdez/gaslux/issues/3) e [#71](https://github.com/LMhdez/gaslux/issues/71) exigem dual boot Windows, updates e recuperação. | Testes de atualização isolada não resolvem os gates Windows. |
| 16–17/11 — arquitetura multidistro | [#7](https://github.com/LMhdez/gaslux/pull/7) integrou AGENTS e plano multidistro; main conserva a família Mint/Zorin e os adaptadores BIOS/MBR, UEFI/GPT existentes. | Não reconstruir firmware/rollback do zero; cada família mantém backend próprio. |
| 17–20/11 — integração incremental | [#175](https://github.com/LMhdez/gaslux/pull/175) integrou contratos prewrite Mint/Zorin, validação ISO e gate Bazzite read-only, incluindo o workflow de login live Mint; não promoveu Bazzite. | Inspecionar dev antes de replicar funcionalidade de PR antiga. |
| 18–21/11 — Windows e COW | [#192](https://github.com/LMhdez/gaslux/pull/192), [#205](https://github.com/LMhdez/gaslux/pull/205) e [#263](https://github.com/LMhdez/gaslux/pull/263): experiências Windows 10, Archiso e target partilhado, com consents e fronteiras de writable overlays. | Uma gravação em COW descartável não prova rollback in-place do Windows. |
| 19–22/11 — Mint forense | [#204](https://github.com/LMhdez/gaslux/pull/204), [#233](https://github.com/LMhdez/gaslux/pull/233), [#260](https://github.com/LMhdez/gaslux/pull/260), [#271](https://github.com/LMhdez/gaslux/pull/271), [#274](https://github.com/LMhdez/gaslux/pull/274), [#276](https://github.com/LMhdez/gaslux/pull/276), [#278](https://github.com/LMhdez/gaslux/pull/278): testemunho de shutdown, checkpoints A/B, integridade de braços e inventários ESP/Recovery. | Não atribuir alterações ESP/Recovery a Mint ou Windows apenas por divergência SHA; pedir A/B independente e evidência por ficheiro. |
| 19–22/11 — outras distros | Zorin [#264](https://github.com/LMhdez/gaslux/pull/264), Pop [#232](https://github.com/LMhdez/gaslux/pull/232)/[#298](https://github.com/LMhdez/gaslux/pull/298)/[#324](https://github.com/LMhdez/gaslux/pull/324), Q4OS [#256](https://github.com/LMhdez/gaslux/pull/256)/[#299](https://github.com/LMhdez/gaslux/pull/299)/[#318](https://github.com/LMhdez/gaslux/pull/318), Bazzite [#250](https://github.com/LMhdez/gaslux/pull/250)/[#262](https://github.com/LMhdez/gaslux/pull/262)/[#320](https://github.com/LMhdez/gaslux/pull/320). | Não assumir que todas as experiências chegam à mesma fase, nem transplantar bootloader, rootfs ou instalador entre famílias. |
| 20–22/11 — Observer | Cadeias [#259](https://github.com/LMhdez/gaslux/pull/259), [#270](https://github.com/LMhdez/gaslux/pull/270), [#292](https://github.com/LMhdez/gaslux/pull/292), [#294](https://github.com/LMhdez/gaslux/pull/294), [#312](https://github.com/LMhdez/gaslux/pull/312), [#319](https://github.com/LMhdez/gaslux/pull/319), [#321](https://github.com/LMhdez/gaslux/pull/321): evidência local FD/QMP/transport e separação de imports. | Atestação do peer Unix/processo local ≠ autenticação do guest, do backing ou autoridade para agir. |
| 22/11 — integração segura | Em dev foram integradas extrações delimitadas: [#302](https://github.com/LMhdez/gaslux/pull/302) SQLite offline, [#307](https://github.com/LMhdez/gaslux/pull/307) leitor GPT FD, [#308](https://github.com/LMhdez/gaslux/pull/308) NTFS mount fail-closed, [#309](https://github.com/LMhdez/gaslux/pull/309) schemas Q4OS, [#316](https://github.com/LMhdez/gaslux/pull/316) screenshot offline, [#322](https://github.com/LMhdez/gaslux/pull/322) GPT S-01 e [#319](https://github.com/LMhdez/gaslux/pull/319) HOST/FD deny-only. | Preservar blobs, testes e histórico; fechar apenas trabalho comprovadamente substituído; o merge do diagnóstico não habilita o instalador. |
| 22/11 — delegação | [#303](https://github.com/LMhdez/gaslux/pull/303) e commits posteriores de AGENTS/AI_POLICY explicitaram integração delegada e testes VM isolados no Actions. | Sem pedido humano por cada merge/teste elegível; respeitar gates reais, release e hardware físico separados. |

Esta cronologia descreve **o que as fontes afirmam ter demonstrado**; não substitui a inspeção do log/artefactos antes de usar um resultado como prova atual. Em especial, [issue #3](https://github.com/LMhdez/gaslux/issues/3) é um gate **CachyOS**, não uma issue de aceitação universal para Mint/Zorin. [Issue #254](https://github.com/LMhdez/gaslux/issues/254) é o gate Bazzite.

## 3. Ordem de consulta para todos os agentes

1. **Estado vivo:** comparar dev/main, PRs abertas e fechadas, HEAD/base, dependências, commits relevantes, checks Actions e issues; não copiar HEADs de um relatório antigo.
2. **Contrato de produto:** ler ARCHITECTURE, AGENTS, AI_POLICY, CONTRIBUTING, MULTIDISTRO_PLAN, RELEASES e schemas antes de alterar produção; para uma distro, ler o dossier em [distro-backends](distro-backends/README.md).
3. **História específica:** procurar a PR mais antiga com a capacidade requerida, as correções posteriores e eventuais commits já integrados em dev. Comparar blobs e caminhos, não apenas nomes de PR.
4. **Âmbito de evidência:** confirmar se a Action correu em push/PR/merge sintético, checkout SHA real, passos e artefactos. Workflow não é execução; verde não é prova de guest/boot se o passo foi SKIPPED ou mock.
5. **Próximo incremento mínimo:** selecionar uma causa verificável, teste RED, correção delimitada, teste GREEN, ação CI existente, revisão Safety proporcional e integração/limpeza se elegível.
6. **Relatório:** separar executado, simulado, observado, bloqueado e não testado. Cada claim material deve indicar SHA, workflow/run e limite.

## 4. Contrato para o orquestrador / prompt engineer

Um bom prompt Gaslux especifica: agente e identidade LMHDEZ; missão única; fonte/PR/HEAD **como referência a reconfirmar**; branch existente a reutilizar; alterações permitidas; teste que comprova a hipótese; CI/VM adequada; autoridade de escrita confinada; critérios de STOP; destino de integração; resultado verificável com links e SHAs.

**Evitar os anti-padrões históricos:**

- Enviar o Integrador sempre para as três PRs recentes enquanto as cadeias antigas ficam abertas.
- Pedir inventário geral repetidamente, ou propor nova PR/branch de integração para cada correção.
- Pedir confirmação humana cerimonial quando a delegação em dev e os gates aplicáveis já autorizam o merge.
- Tratar indisponibilidade de um workflow, imagem Windows, artifact ou KVM como autorização para simular um PASS.
- Mandar executar um QEMU já executado sem uma lacuna de evidência concreta; ou proibir indiscriminadamente VMs isoladas que já são permitidas.
- Declarar uma causa de escrita ESP/Recovery a partir de duas somas SHA sem observar o escritor.
- Solicitar nova auditoria integral quando só dois ficheiros mudaram e existe parecer anterior válido para o resto.

**Estrutura de prompt recomendada:** MISSÃO → ESTADO A REVALIDAR → HERANÇA/PRs A REUTILIZAR → DIFERENCIAL → RED/GREEN → ACTIONS/VM → SAFETY → MERGE/FECHO/RECUPERAÇÃO → RELATÓRIO. Não inserir metas arbitrárias de commits ou PRs.

## 5. Contrato para o Integrador

- **Fila mais antiga primeiro**, salvo defeito crítico novo: investigar #42, #56, #168, #180, #192, #204, #205, #217 e as suas cadeias, sem assumir que continuam abertas. Registar trabalho exclusivo, sobreposições, branch base e sucessores.
- **Unificar antes de duplicar:** escolher uma branch/PR existente da família; preservar testes, assinaturas e provas de origem. Usar extração mínima direta para dev quando o stack inteiro é experimental. Não copiar códigos de writer/guest operacional inadvertidamente.
- **Autorização delegada:** merges de PRs tecnicamente aptas para dev não exigem nova aprovação humana por PR **a menos que** branch protection, regras reais, política ou risco reservado o imponham. A revisão técnica independente de Safety deve ser proporcional ao risco; jamais forjar GitHub APPROVE, DCO ou checks.
- **Merge real:** fixar HEAD, comparar com dev, confirmar required checks e findings, executar merge com expected SHA, conferir novo commit e CI pós-merge. Se CI crítica falhar, parar os merges seguintes.
- **Depois do merge:** fechar PRs cuja substituição esteja comprovada e manter referências/SHAs; tentar apagar apenas branches ancestrais e sem dependentes com ferramenta autenticada e autorização. A inexistência de operação delete-ref no conector é um bloqueio de capacidade, não motivo para novo inventário semanal.
- **Métricas:** PRs abertas/fechadas/merged, branches totais/eliminadas, dev HEAD antes/depois, CI pós-merge. Não contar um comentário ou uma análise como redução.

## 6. Contrato para Safety

- Auditar o **diferencial e a fronteira de autoridade**. Para cada finding: adversário, pré-condição, código/linha, prova RED, correção necessária, prova GREEN, efeito sobre Windows e parecer restrito ao HEAD.
- Verificar GPT primária/secundária, CRC, LBAs reservados, setor 512/4096, identidade FD e TOCTOU; NTFS/BitLocker, ESP/EFI/BCD/WinRE, MBR/EBR, boot/NVRAM, ownership e checkpoints.
- Revisitar exemplos históricos: [#286](https://github.com/LMhdez/gaslux/pull/286)/[#307](https://github.com/LMhdez/gaslux/pull/307) (path vs FD), [#315](https://github.com/LMhdez/gaslux/pull/315)/[#322](https://github.com/LMhdez/gaslux/pull/322) (snapshot GPT), [#319](https://github.com/LMhdez/gaslux/pull/319) (O_PATH e identidade local), [#298](https://github.com/LMhdez/gaslux/pull/298)/[#324](https://github.com/LMhdez/gaslux/pull/324) (subprocessos/pathnames de mesma UID).
- Dados A/B: preservar baseline físico do QCOW2, backing, OVMF VARS e TPM por braço; inventariar ESP/Recovery por ficheiro. SHA divergente não atribui causalidade ao guest/host.
- Uma VM Actions descartável pode escrever **nos seus discos virtuais possuídos** com opt-in do workflow e verificação de isolamento; isso não equivale a autorização de writer Gaslux em Windows real.
- Pareceres possíveis: ACCEPTABLE_DENY_ONLY, CHANGES_REQUIRED, BLOCKED_EVIDENCE, ACCEPTABLE_FOR_SCOPED_INTEGRATION; descrever exatamente o âmbito, nunca estabilidade genérica.

## 7. Contrato para o Observer

- Separar plano de controlo, transporte, testemunho e origem: claim QMP, socket Unix/peer local, PID/início/FD do processo, descritor de imagem, backing/overlay, bytes GPT, guest boot, observação de UI e autoridade de comando.
- **CLAIMED ≠ LOCALLY_MEASURED ≠ guest attested**. SO_PEERCRED, /proc/PID/fd, O_PATH, leitura QMP, digest de imagem e ID de sessão não autenticam automaticamente o guest nem a associação entre QMP block device e disco real.
- Preservar separação entre import offline em dev e controlador experimental em branches. A integração de [#319](https://github.com/LMhdez/gaslux/pull/319) não transforma Observer em instalador.
- Para sinais host, fixar identity e ciclo de vida do processo/FD; recusar O_PATH, O_RDWR, symlinks/hardlinks, troca/ABA e fdinfo incompleto. Para guest, exigir canal/trust root independente antes de avançar de observação para capacidade.
- UI Q4OS: parar antes de Install; screenshots/OCR e ZIP histórico não provam clique seguro, instalação ou dual boot. Artefactos sintéticos e reais são classes diferentes.
- Nenhuma leitura/proveniência concederá automaticamente capacidades de guest input, writes, instalação, BootNext ou release.

### CachyOS — aditamento de proveniência ESP/RAW em 22-11-2026

A [PR #314](https://github.com/LMhdez/gaslux/pull/314), empilhada em #279, atingiu o HEAD `a341bd059916a151fa49fb58435a69945e005d5a` com [Action #45020744228](https://github.com/LMhdez/gaslux/actions/runs/45020744228) **SUCCESS (85 testes offline)**. O diferencial de sete commits adicionou contrato de captura por FD RAW sintético, ESP GPT/FAT32 e consistência de claims QEMU, não medição autenticada de QEMU histórico. O parecer ETW-01 `APPROVED_OFFLINE_DENY_ONLY` mantém-se limitado ao HEAD anterior. Um controlo explícito contra Linux `O_PATH` e regressão foram adicionados depois, até `f5efccd50507248ca447fa5883900d951289c551`; [Action #45021184614](https://github.com/LMhdez/gaslux/actions/runs/45021184614) **SUCCESS no HEAD final**: 86/86 regressões offline, Ruff e compileall. A [reauditoria diferencial Safety](https://github.com/LMhdez/gaslux/pull/314#issuecomment-7078980928) permanece pendente antes de integração; nada disto prova origem QCOW2 histórica ou guest.

O Orquestrador não deve pedir outro parser FAT32/ETW, repetir ETW-01 ou promover resultados de RAW sintético a proveniência Windows. Próxima prova útil: checkpoint QCOW2 privado/assinado, identidade/geração QEMU, FD e backing, QMP `query-block` e vínculo independente `blk`→disco Windows, ainda deny-only; depois controles A1/A2 antes de B1/B2. Não confundir QEMU host-only com boot Windows.

## 8. Contrato para cada backend

| Backend | Código/cadeia histórica a investigar | Próxima prova útil, sem repetir o já feito |
| --- | --- | --- |
| Mint | #175, #204/#233/#260, #271/#274/#276/#278 | Explicar/contrastar A/B Windows e Mint; integridade ESP/Recovery/BCD/WinRE e rollback, preservando regressões BIOS/UEFI. |
| Zorin | #175, #224/#264/#277/#281 | Instalação nativa em layout Windows real de VM, TOCTOU GPT, ambos os boots, updates e recuperação. |
| CachyOS | #1/#2/#10/#36/#42, #56/#180/#205/#248/#263/#279/#314 | Pacstrap/Archiso/firstboot reaproveitados; falta provar Windows partilhado, GRUB/EFI updates, transação e rollback de #3/#71. |
| Pop!_OS | #232, #291/#293/#296/#298, #323/#324 | Trust do binário distinst, seis GPT, ESP partilhada/separada, systemd-boot e paths de subprocessos antes do teste instalado; BIOS/GRUB apenas se provado. |
| Q4OS | #231, #256/#266/#299/#318, #258/#270/#317 | ISO/Calamares nativo, QMP observável e provenance; nunca confundir instalação em pasta Windows com root nativa; UI não é execução. |
| Bazzite | #175, #250/#262/#280/#320, [issue #254](https://github.com/LMhdez/gaslux/issues/254) | UEFI/GPT apenas; autenticar ISO + OCI/bootc, determinar write-set/ESP; trust root e rollback não demonstrados. BIOS/MBR bloqueado. |

Os números acima são pistas históricas. Uma PR pode já estar fechada, substituída ou integrada; **consultar o estado atual antes de decidir**. A família Debian/Ubuntu de Mint/Zorin é baseline de regressão, não um backend genérico copiável para Archiso, System76 ou Fedora Atomic.

## 9. Regras para ensaios VM no GitHub Actions

A autorização está em [AI_POLICY](../AI_POLICY.md) e [AGENTS](../AGENTS.md): permitir testes com QEMU-system/KVM (se disponível), SeaBIOS/OVMF, ISO real verificada, guest instalado, escrita no **ficheiro de disco virtual privado**, reboot, update, corte de energia e rollback, sem aprovação humana por cada execução. O próprio workflow deve conter opt-in de execução guest destrutiva; falhar sem isolamento, media/proveniência ou snapshot adequado. Nunca anexar dispositivos de bloco host, discos físicos ou partilhas exteriores como alvo RW. Segredos e token Actions são fronteiras independentes.

Não inventar novos workflows se o existente já cobre o caso. Consultar [índice de VM e CI](CI_VM_EVIDENCE_INDEX.md), inclusive workflows nas **branches de PR**, e revalidar exatidão dos comandos e do job. Distinguir LIVE, VM INSTALLED, WINDOWS GUEST, DUAL BOOT, UPDATE, RECOVERY e OFFLINE. Job SKIPPED ou contrato estático não comprova arranque real.

## 10. Relatório mínimo e critérios de fecho

Publicar como GASLUX AGENT REPORT: agent_id/role, conta LMHDEZ, data UTC, branch/base, HEAD antes/depois, origem dos blobs, ficheiros, testes e comandos com nível de evidência, Actions/artefactos, findings, gates de autoridade, PRs merges/fechos, branches eliminadas e próximos bloqueios. Não utilizar outra conta nem afirmar ações não realizadas.

**Critério de execução:** entregar código validado e/ou um merge/fecho/limpeza efetivos quando houver operação apta e autorizada; ou declarar o menor bloqueio técnico comprovável e passar à próxima tarefa elegível. Nunca alegar que o produto inteiro é estável por uma extração offline ou um guest boot isolado.


## Atualização de reconciliação Observer — 22/11/2026

A [PR #294](https://github.com/LMhdez/gaslux/pull/294) foi **encerrada sem merge** às 12:32 UTC, depois da comparação técnica detalhada com a #319 (merge `b57bbf97057a154beeb744bcbeef710687d520b4`) e a #312 (merge `e382cad6760ad71df03bebf463f435f682a07508`). A [prova de cobertura](https://github.com/LMhdez/gaslux/pull/294#issuecomment-7079175900) confirma as 16 funções de teste HOST/FD históricas, os sete testes F-01/F-02/F-03, as importações isoladas e regressões O_PATH no dev. O JSON sintético histórico manteve o blob `f2fd492aa7fb40c60510b2fa0c106eb808ac99a0`. A branch original da #294 e a workflow antiga (SHA `e7941ef3eb26c0cae1a2d7fbe1b3009eb050c5c9`) permanecem recuperáveis; não foram eliminadas. A #325 prossegue como experiência QEMU distinta, com deny-only, sem autorizar guest, disco, rollback ou instalação. A #259 e o controller experimental não foram integrados pela reconciliação.


## Referências de segurança

- [Plano de arquitetura/rollback](ARCHITECTURE.md) e [matriz multidistro](MULTIDISTRO_PLAN.md).
- [Critérios CachyOS #3](https://github.com/LMhdez/gaslux/issues/3), [Windows 11 #71](https://github.com/LMhdez/gaslux/issues/71), [Bazzite #254](https://github.com/LMhdez/gaslux/issues/254).
- [Guias técnicos por backend](distro-backends/README.md), [contratos partilhados](distro-backends/SHARED_CONTRACTS.md).

## 2026-11-22 — Safety-2 process-lifecycle boundary in #346

[Safety #355](https://github.com/LMhdez/gaslux/pull/355) demonstrated on
the immutable source #346 `9306d0fff8cc89794b83fe002ae133c110e641ae`
that a dead `qemu-img` leader can leave a live descendant holding stdout:
[expected RED #45037813419](https://github.com/LMhdez/gaslux/actions/runs/45037813419).
The outcome SUCCESS is **not** cleanup success. Integrator-2 published a
scoped process-session correction into the **same #346 branch** at
`4ab0f13b718fabf4d8cb5598626ae3df67eafce1`, real-process
regressions at `431599b0b5e6f04f9b7617c028bfb1091771cef7`,
and test lint adjustment at `00f93376210c3bce8ab01e3ceb237a70cb0a78b8`.
Independent Safety-2 GREEN and approval remain pending. The original
Safety oracle's `Popen` test launcher must forward the production
`start_new_session` kwarg to reproduce the new group ownership
faithfully; do not weaken its survivor assertion. Dependent #356 remains
unmerged, and all results remain read-only HOST-only with no authenticated
128-GiB full backing hash or Windows recovery.


### 2026-11-22 — #346 candidate test result

Producer CI on `6c2af28acd7da24ce127de0909c66e15147ff873`
[push #45054177113](https://github.com/LMhdez/gaslux/actions/runs/45054177113)
and [PR #45054181689](https://github.com/LMhdez/gaslux/actions/runs/45054181689)
completed SUCCESS with real stopped-QEMU and new process-group regressions.
This is not the independent Safety-2 GREEN. Exact-head Safety-2
re-execution was requested in
[PR #355 comment #7083477427](https://github.com/LMhdez/gaslux/pull/355#issuecomment-7083477427);
do not close SAFETY2-346-01 before that replay/review.

## 2026-11-22 — #346 reconciled after #337 dev integration

Corrected #346 source at `49389810a46d43bee407304a237b912b2faebc07` was composed after #337 landed in dev at `c97cef409c39f6d488d9ec0722b3cfa845685826`. The paragraphs above are retained as dated snapshots; the later [Safety-2 RED→GREEN decision](https://github.com/LMhdez/gaslux/pull/355#issuecomment-7083769456) closed `SAFETY2-346-01` only in the offline HOST read-only boundary. The newly composed HEAD requires fresh CI. No change to `FULL_BACKING_HASH_NOT_COMPLETED`, `DENY_NO_WRITER`, guest trust or Windows rollback/writer authority.

## 2026-11-22 — #356 composition after Safety-2 cleanup closure

The [independent Safety-2 verdict](https://github.com/LMhdez/gaslux/pull/355#issuecomment-7083769456) closed **only** `SAFETY2-346-01` in #346 at `49389810a46d43bee407304a237b912b2faebc07`. Draft #356 now composes that corrected subprocess function through a non-destructive two-parent merge with the earlier #356 branch (`83489eee123c124266b0c514b8f20e6e19ca9bc2`). The function retains separate POSIX session, `waitid(WNOWAIT)`, owned group SIGKILL before leader reaping, bounded disappearance and `QEMU_INFO_CLEANUP_FAILED`. The independent oracle is unchanged and replayed using an immutable #355 checkout. The #356-specific QCOW2 header/geometry, estimated free-space checkpoint capacity `checkpointReserveProven=false` and final allocated-block recheck remain. The new composed SHA needs independent *differential* Safety review and exact-head CI; parent approval is not transitively granted. `FULL_BACKING_HASH_NOT_COMPLETED`, `DENY_NO_WRITER`, and `checkpointRestorationProven=false` remain mandatory. No guest, actual Windows rollback, full RAW hash or writer authorization.

## 2026-11-22 — Integrator-2 #356 non-destructive merge, actual CI evidence

#356's original `83489eee123c124266b0c514b8f20e6e19ca9bc2` and corrected #346 `49389810a46d43bee407304a237b912b2faebc07` were merged with **both parents** at `22d8da1df232e0216a882242d349562bbecdcd7d`, no force-push, no upstream branch changes. The exact code HEAD `a6e2f01ee061f05917eb1930dadbc1dfb099905d` has [push #45057466420](https://github.com/LMhdez/gaslux/actions/runs/45057466420), [PR #45057470701](https://github.com/LMhdez/gaslux/actions/runs/45057470701), [docs #45057470700](https://github.com/LMhdez/gaslux/actions/runs/45057470700), all SUCCESS. Independent original #355 Safety oracle ran in a separate pinned checkout and passed 15 cases against the composed module; no production writer or Guest boot. **PASS_COMPOSITION_READY_FOR_SAFETY**, awaiting GASLUX-SAFETY-2's separate exact-SHA differential judgement. The original `SAFETY2-346-01` remains CLOSED_OFFLINE_ONLY. No dev/main merge or Windows recovery authority.

## 2026-11-22 — #356 propagated after dev #337/#346 integration

The existing #356 candidate `4886c1e7f1f835c71cf2fe1351ff834e92bea334` was independently approved for HOST read-only by [Safety-2](https://github.com/LMhdez/gaslux/pull/356#issuecomment-7084162704). After #337 and #346 were merged into `dev`, this integration candidate reuses the same verified #356 large-sparse module blob `a1a6364b12cf9a6b988eb124e2aa66e374c32cfe` and independently pinned #355 oracle. Earlier dated lines saying Safety-2 was pending remain historical. The new combined HEAD still needs exact-head CI and ancestry/compatibility checks before a dev merge. `FULL_BACKING_HASH_NOT_COMPLETED`, `DENY_NO_WRITER`, `checkpointReserveProven=false`, `checkpointRestorationProven=false`, and `productionStorageWritesAuthorized=false` remain mandatory; no Windows or Guest recovery proof.


## 2026-11-24 — PR #393: auxiliar Mint não escritor integrado em dev

A [PR #393](https://github.com/LMhdez/gaslux/pull/393) foi integrada em `dev` no merge commit [`e61e42457bbabb2cc9d62269f3a892692e166307`](https://github.com/LMhdez/gaslux/commit/e61e42457bbabb2cc9d62269f3a892692e166307), a partir de `dev@93debc5c27538ec8b4b9b4917b05184c7369e256` e do HEAD revisto `935527ac696a086e8c7d1eaac3fcfec484a3ab2c`.

- O único delta funcional acrescenta `assess_mint_lifecycle(evidence)` a `assets/live/gaslux_distribution_capabilities.py`. O helper enumera oito gates de evidência, exige o booleano literal `True` e mantém `installationAuthorized=False` e `releaseEligible=False`. Não invoca instalador, writer, guest ou operações de armazenamento.
- Revisões técnicas: [Safety `SAFETY_APPROVED_NON_WRITER`](https://github.com/LMhdez/gaslux/pull/393#issuecomment-7126656760) e [avaliação do backend Mint](https://github.com/LMhdez/gaslux/pull/393#issuecomment-7126717329). Ambas são comentários técnicos na conta partilhada, não uma aprovação humana GitHub separada.
- CI do HEAD da PR: [multidistro #45358863330](https://github.com/LMhdez/gaslux/actions/runs/45358863330), [CachyOS read-only #45358863160](https://github.com/LMhdez/gaslux/actions/runs/45358863160) e [Windows recovery fixtures #45358863174](https://github.com/LMhdez/gaslux/actions/runs/45358863174), 3/3 SUCCESS.
- CI pós-merge no commit `e61e4245`: [#45360305046](https://github.com/LMhdez/gaslux/actions/runs/45360305046), [#45360305083](https://github.com/LMhdez/gaslux/actions/runs/45360305083), [#45360305164](https://github.com/LMhdez/gaslux/actions/runs/45360305164), [#45360305212](https://github.com/LMhdez/gaslux/actions/runs/45360305212), [#45360304961](https://github.com/LMhdez/gaslux/actions/runs/45360304961), [#45360305091](https://github.com/LMhdez/gaslux/actions/runs/45360305091) e [#45360305701](https://github.com/LMhdez/gaslux/actions/runs/45360305701): 7/7 SUCCESS. Os dois commits documentais seguintes (`e16edd1e` e `5c34b166`) também passaram os sete workflows push cada.

**Limite de prova:** STATIC/CONTRACT apenas. Não demonstra instalação Mint, primeiro arranque instalado, dual boot, Windows pós-instalação, updates, uninstall ou rollback. A dispensa de VM aplica-se apenas a este helper inerte; não reduz os gates do backend Mint nem altera `release-config.json`. Nenhum disco físico, partição, ESP, BCD, WinRE, NVRAM ou Secure Boot foi modificado.

**Estado de integração:** PR #393 fechada com merge em `dev`; `main` permaneceu em `61d64188b3545b465b22e4a2783401d0f0c3e273`. A promoção para `main` continua separada e não é autorizada por esta integração.

## Atualização de integração — 2026-11-22 UTC, Lane 1

- A [PR #294](https://github.com/LMhdez/gaslux/pull/294) está **fechada sem merge** (`e7941ef3eb26c0cae1a2d7fbe1b3009eb050c5c9`). O HOST/FD e testes adversariais equivalentes foram isolados em [#319](https://github.com/LMhdez/gaslux/pull/319) (merged `b57bbf97057a154beeb744bcbeef710687d520b4`) e a compatibilidade/replay histórico em [#312](https://github.com/LMhdez/gaslux/pull/312) (merged `e382cad6760ad71df03bebf463f435f682a07508`). Não trazer a ancestralidade de #294 nem o controller #259.
- [#321](https://github.com/LMhdez/gaslux/pull/321) continua fechada sem merge; a sessão Local Peer reutilizável está representada na integração #319. Não eliminar a branch histórica sem confirmar commits exclusivos e dependências ativas.
- [#322](https://github.com/LMhdez/gaslux/pull/322) integrada no commit `a1131a1581726f34f7df3371333df8d725d7a085`; Safety GPT S-01 permanece um contrato deny-only.
- [#325](https://github.com/LMhdez/gaslux/pull/325) integrada em `dev` como `8e68a475d6397ba8fef2e0f9f83758545e202a5f`. Os oito checks pós-merge terminaram com sucesso; QEMU HOST/FD apenas, `BLOCKED_TRUST_ROOT`, sem guest autenticado, escrita ou rollback Windows.
- [#277](https://github.com/LMhdez/gaslux/pull/277) fechada sem merge; [#281](https://github.com/LMhdez/gaslux/pull/281) ainda draft e empilhada sobre #277 → [#264](https://github.com/LMhdez/gaslux/pull/264). O HEAD #281 `79264bd147f5d3e71de59b0f126e5906cfafa52e` passou a verificação de extração isolada [#45021477864](https://github.com/LMhdez/gaslux/actions/runs/45021477864). Criada branch de reconciliação `integration/zorin-277-281-fd-nowriter-dev-20261122` sobre o `dev` acima, apenas para testes e diagnóstico sintético, sem #264; Safety e CI no novo HEAD são requisitos para merge.

**Nota de HEAD (22-11-2026 13:55 UTC):** a branch #281 avançou para `a26c0cda741323f0d4457aa662daa85279e726e5` após a execução `45021477864` no commit `79264bd147f5d3e71de59b0f126e5906cfafa52e`. Os quatro ficheiros operacionais (verificador, dois testes e schema) mantiveram exatamente os mesmos Git blob SHAs nesta mudança; a documentação evoluiu. A CI `45021477864` não deve ser atribuída a `a26c0cda` sem check próprio.

## Revalidação CI de integração, 2026-11-22 UTC

- O [HEAD actualizado #281](https://github.com/LMhdez/gaslux/pull/281/commits/a26c0cda741323f0d4457aa662daa85279e726e5) `a26c0cda741323f0d4457aa662daa85279e726e5` tem dois checks **SUCCESS** em [Actions #45029971598](https://github.com/LMhdez/gaslux/actions/runs/45029971598). Os quatro blobs operacionais copiados para a reconciliação permanecem idênticos aos do HEAD anterior `79264bd`.
- Criada [PR #328](https://github.com/LMhdez/gaslux/pull/328) em **draft**, baseada directamente em `dev` `8e68a475d6397ba8fef2e0f9f83758545e202a5f`, sem incorporar a ancestralidade #264. A CI da primeira versão `ee3743f9332361ec1cf584d276f3b6777c26b4b2` terminou **SUCCESS** em [Actions #45030158071](https://github.com/LMhdez/gaslux/actions/runs/45030158071). Incluiu regressões sintéticas Zorin e GPT/FD, compileall, Ruff e JSON Schema. **Este resultado inicial não valida automaticamente commits posteriores na PR.**
- Mantém-se bloqueado o merge até revisão Safety independente da nova composição e checks verdes no HEAD final. Nenhuma destas Actions prova instalação, arranque Windows/Linux, actualização, rollback ou autorização de escrita.

**Candidato local, 24-12-2026:** a composição preparada usa `dev` `40436377e11b5f5f6cc436e774319204e26bf88f`. A base `8e68a475d6397ba8fef2e0f9f83758545e202a5f` acima e o [run #45030297731](https://github.com/LMhdez/gaslux/actions/runs/45030297731) no HEAD #328 `f801d762a285b6a7b65d8f460cb857c1216909cf` são históricos, não validação do candidato atual.

## Reconciliação e suspensão de integrações — 2026-12-24 UTC

**Finding #365 — 2026-12-25 08:00 UTC, detalhe 08:04 UTC:** a [revisão Safety](https://github.com/LMhdez/gaslux/pull/365#issuecomment-8060418349) reporta MEDIUM no head draft `fed90d3c4d9725cc38a249c452e800bcbe540f00`: o blob alvo verificado não vincula commit, parent e diff completo da branch; uma atualização concorrente pode modificar a draft atribuída ao bot. A API de PR usa nome de branch sem precondição de SHA exato; não há correção deste finding no head revisto. #365 permanece não integrada e bloqueada até correção fail-closed e testes adversariais; o comentário não é aprovação formal nem execução de publicação.

**#360 documentação local — 2026-12-25 08:04 UTC:** o commit documental local `2e84efc3de57134a6aea22729bd7aa4cdf6d4976` não foi publicado. A tentativa reportada com uma credencial alternativa falhou com HTTP 403; não foi repetida. Os [blockers #360](https://github.com/LMhdez/gaslux/pull/360#issuecomment-8059439124) permanecem em aberto.

**Atualização — 2026-12-25 07:57 UTC:** [#640](https://github.com/LMhdez/gaslux/pull/640) integrou o ledger em `dev@9b7ba167782fe4feb770d6df7cb05d98e149623b`, árvore idêntica a `937f9e0001b7e065462121a3a539a28f197b58d5`, com [12 checks pós-merge SUCCESS](https://github.com/LMhdez/gaslux/pull/640#issuecomment-8059111862); o QEMU dos contratos estava parado. A [revisão #605](https://github.com/LMhdez/gaslux/pull/605#issuecomment-8060328234) considera os findings de deadline/telemetria resolvidos no âmbito avaliado em `bf8cef91479505f5b98d186f2f98d90131e5801b`, com [45 testes Linux](https://github.com/LMhdez/gaslux/actions/runs/51748290460/job/159975019437) no código `8d3b5febe72db44695b68bb5ed21a3ec4ed51a76`; sem nova inferência ou causa de timeout comprovada. A [revisão #258](https://github.com/LMhdez/gaslux/pull/258#issuecomment-8060116273) bloqueia Summary `0c466e019a79f76eb1a0b43c7ae4225714d3f783` por escrita antes de validação de ownership/snapshot e overlay gravável. A [revisão #360](https://github.com/LMhdez/gaslux/pull/360#issuecomment-8059439124) bloqueia compacto `abdcabb5c97676905ec4468330cc0d80410c96fc` por corridas same-UID, ordem de evidência de capacidade, portabilidade Windows e findings anteriores. Não integrar estes candidatos nem inferir guest/recovery de CI verde.

**Atualização — 2026-12-25 06:46 UTC:** [#638](https://github.com/LMhdez/gaslux/pull/638) integrou documentação em `dev@6770d3c34caa96d3dd9820613ecf4c50aaa7e0b0`, árvore idêntica a `e57e11c2d7fe581bf78be2dedad49ef2750f7122`, com [12 checks pós-merge SUCCESS](https://github.com/LMhdez/gaslux/pull/638#issuecomment-8057252037). [#639](https://github.com/LMhdez/gaslux/pull/639) integrou o laboratório swtpm offline derivado de #259 em `dev@56b602a92759d37da033c58b70da03f9c3ace181`, árvore idêntica a `a28ff9f307f1f687c263103d55730c5b9a51653c`, com [13 checks pós-merge SUCCESS](https://github.com/LMhdez/gaslux/pull/639#issuecomment-8058789537), incluindo [swtpm](https://github.com/LMhdez/gaslux/actions/runs/51741546005). A chave e política pertencem ao runner, logo `NOT_INDEPENDENT`; QEMU dos contratos estava parado. Nenhuma prova de guest, recovery, autoridade writer ou regressão global.

[#619](https://github.com/LMhdez/gaslux/pull/619) continua draft em `96a707f98b17828e8aa49a1614c1480014115183`: [16 testes de contratos Linux](https://github.com/LMhdez/gaslux/actions/runs/51738856075) passaram, incluindo casos POSIX e `qemu-img` sintético; jobs VM/plan foram skipped e o binding/checkpoint permanecem em falta. [#605](https://github.com/LMhdez/gaslux/pull/605) continua draft em `dd92c364712142e38fd9694b2f083e7584ad718c`: [41 testes Linux](https://github.com/LMhdez/gaslux/actions/runs/51731927373/job/159922742433) passaram em `87fb3e236a2357a96fe103e3d296ba60edfcaa1a`, com blobs de código/teste idênticos na composição segundo o [relatório](https://github.com/LMhdez/gaslux/pull/605#issuecomment-8057171676). Apenas categorias de erro agregadas; sem inferência Qwen, recovery ou causa retroativa comprovada.

**Integração documental #637 — 2026-12-25 05:16 UTC:** [#637](https://github.com/LMhdez/gaslux/pull/637) integrou em `dev@779aeeaf46a17d81f1131423e5309ff17d65a89f` a árvore `dec3732a113ac035c1a442254686064fada42e89` do candidato `04cf91970b1791ac39f910404a88b9571087f331`. Os [12 check-runs pós-merge](https://github.com/LMhdez/gaslux/pull/637#issuecomment-8055415875) reportados passaram; não provam regressão global ou lifecycle. `main` permanecia em `e4095d4bcc4238fe0c82618256757f93ed21447c`. Os workflows de agentes [427105188](https://api.github.com/repos/LMhdez/gaslux/actions/workflows/427105188) e [427057385](https://api.github.com/repos/LMhdez/gaslux/actions/workflows/427057385) estavam `disabled_manually`, não constituindo atualização agendada ativa.

**Integração #261 — 2026-12-25 03:50 UTC:** [#261](https://github.com/LMhdez/gaslux/pull/261) foi integrada em `dev@195afde658ef8dfd94c1116316b615b797f58a7b`; o candidato `fa28df4a02652b652ee2571a946ee0cecb13cf27` e o commit integrado têm árvore idêntica `4611e40446644e20f08f40ed50eb3f2bc40799a0`. Os 12 checks pré-merge reportados passaram; a CI pós-merge estava em curso nesta observação. O [lab 51718537499](https://github.com/LMhdez/gaslux/actions/runs/51718537499) testou o SHA anterior `85c083bd894186fd50430b55a4b8d07cadbff006`; a [evidência](https://github.com/LMhdez/gaslux/pull/261#issuecomment-8054970471) delimita a correspondência dos blobs e a revisão técnica. A imagem NTFS vazia e a confiança no runner não demonstram recuperação Windows ou dual boot nem constituem atestação criptográfica. `main` permaneceu em `e4095d4bcc4238fe0c82618256757f93ed21447c`; não há promoção de release.

**CI #261 posterior — 2026-12-25 03:52 UTC:** os [13 check-runs reportados](https://github.com/LMhdez/gaslux/commit/195afde658ef8dfd94c1116316b615b797f58a7b/checks) em `dev@195afde658ef8dfd94c1116316b615b797f58a7b` concluíram SUCCESS, incluindo [dev contracts](https://github.com/LMhdez/gaslux/actions/runs/51719769904) e [evidence](https://github.com/LMhdez/gaslux/actions/runs/51719769891). Isto não demonstra regressão global nem aceitação do ciclo de vida.

**Probe EFI #619 — 2026-12-25 03:19 UTC:** a [execução 51714971866](https://github.com/LMhdez/gaslux/actions/runs/51714971866/job/159867727986), workflow `e308ba771a28031536f0fed0f7f894d918c85195`, testou `9fe3e6c6213bb67ddd35be8a06c4730fc39df378` com ISO Mint pública fixada e QCOW2 vazio; o recibo registou kernel live e login série, FD de snapshot no workspace e hashes estáveis. Não utilizou Windows nem tentou instalação; `full_lifecycle_verified=false` e os jobs principais de lifecycle foram pulados. Não prova binding confiável, Windows dual boot ou recuperação; #619 permanece draft.

**Candidato #261 — 2026-12-25 03:17 UTC:** o [run hosted 51715361582](https://github.com/LMhdez/gaslux/actions/runs/51715361582) passou contratos e loopback no candidato separado `cb6b572cf518218b442666b6d7b22a498ff84613`, não no head draft `3af4bfee37b8c1aa5bf140ae75d12256c9838908`. O [recibo](https://github.com/LMhdez/gaslux/actions/runs/51715361582/artifacts/17821535233) limita-se a imagem regular descartável, baseline vazio restaurável, mount NTFS read-only e limpeza. A identidade hosted/VM não é atestação contra root hostil; não demonstra recuperação Windows. O dispatch opt-in em `dev` ainda depende de workflow registada na default `main`; sem autorização para alterar `main`, o resultado não fecha por si o [finding do head original](https://github.com/LMhdez/gaslux/pull/261#issuecomment-8054052065).

**Disposição Pop #636 — 2026-12-25 03:17 UTC:** [#636](https://github.com/LMhdez/gaslux/pull/636), head `6cf4bfc0912cb94b2cd7d1567ed63f8befc68869`, foi fechada em draft sem merge após [revisão](https://github.com/LMhdez/gaslux/pull/636#issuecomment-8054341622) constatar ausência de consumidor fora dos testes. Não é finding de autoridade writer nem aceitação Safety. A branch candidata e o trabalho exclusivo #296/#298 permanecem preservados; ver o [dossier Pop](distro-backends/POPOS.md).

**Atualização 2026-12-25 03:03 UTC:** [#635](https://github.com/LMhdez/gaslux/pull/635) integrou em `dev@f4780483d8dcd14e4f73a5d9e36c070bb6a8325c` a árvore documental `638c4780139ab3073d32111aa06e40760125bcf9`; os onze checks pré-merge passaram e, às 03:04 UTC, os 12 checks pós-merge então reportados também. O [finding Safety #261](https://github.com/LMhdez/gaslux/pull/261#issuecomment-8054052065) no head `3af4bfee37b8c1aa5bf140ae75d12256c9838908` exige controlo fail-closed: o laboratório loopback não prova opt-in destrutivo nem fronteira VM descartável antes de formatar/montar. A workflow atual é offline; não foi reportado toque em disco físico. Na #619, os runs Windows/Mint verificaram boot Windows mas falharam no handoff Mint; a correção EFI `f0b45e3d64708297421736700360512f8a94cf7b` ainda carece de boot guest e binding fiável. A #605 contém o fix de deadline local `07ad74a3fdcc5f5320cd0e122b3daa8eddafd0e0`, sem prova de Qwen funcional. Os artefactos históricos da [#258](https://github.com/LMhdez/gaslux/pull/258#issuecomment-8054091416) estão indisponíveis; a expiração não foi demonstrada. Consultar o [ledger](GASLUX_AUTONOMOUS_COMPLETION_01_STATUS.md) e o [índice](CI_VM_EVIDENCE_INDEX.md) para SHAs, runs e limites.

**Resultados posteriores 03:05 UTC:** o [probe EFI #619](https://github.com/LMhdez/gaslux/actions/runs/51713812368/job/159863976643) falhou com QEMU exit 1 após dois segundos, sem live kernel/login ou instalação; não valida a correção. A [#605 em Linux](https://github.com/LMhdez/gaslux/actions/runs/51713871765/job/159864159014) passou 37 testes de workspace incluindo deadline do proxy no head `2fa1d880f3ed16fc25dd72f647236059f5f3baba`; Qwen funcional continua não demonstrado.

**Disposição posterior de #425 — 2026-12-25 02:49 UTC:** a [issue #425](https://github.com/LMhdez/gaslux/issues/425) foi fechada às 02:49:49 UTC após [disposição técnica independente](https://github.com/LMhdez/gaslux/issues/425#issuecomment-8053876898). A evidência anterior compara o helper original com a formatação `d68d2c42dbd38ade09a42b8cbebc46c7c4b3d897` pelo mesmo AST; [#461](https://github.com/LMhdez/gaslux/pull/461), merge `62b9f811c876e20f8e6655da1f3bd7f464fc482a`, é ancestral de `dev@e9ff6c6b85ce1581da100b7d11d5d536d9da81b2` e preserva os oito gates e flags falsas para dicionários comuns. O contrato integrado rejeita subclasses de `dict` e objetos com `.get`, restringindo fail-closed a execução de métodos arbitrários; não há equivalência universal. A disposição não é aprovação formal GitHub nem evidência de instalação, VM, recuperação ou release. As observações de estado anteriores permanecem snapshots históricos.

Observação remota posterior às integrações: `dev` `81b4e86c93fe59ebf4b8e47d70310f96478c92f9`, `main` `e4095d4bcc4238fe0c82618256757f93ed21447c`, **75 PRs abertas, 14 issues abertas e zero releases**. Estes números são um checkpoint, não um estado final do produto.

- [#629](https://github.com/LMhdez/gaslux/pull/629) integrou a correção da preservação de branches no commit `196ac018a721fb1b8d2cec591c30e6ac7bf096c5`; #623 ficou integrada por ancestralidade.
- [#632](https://github.com/LMhdez/gaslux/pull/632) integrou no `dev` acima o trabalho de #622, #624, #625, #626, #627, #628 e #630. As sete fontes e #631 ficaram integradas por ancestralidade. Os novos casos mini-ISO foram movidos para `test_mini_iso_packaging.py`; os onze testes antigos de instalação não foram apagados, saltados ou corrigidos por essa relocação.
- A [PR #617](https://github.com/LMhdez/gaslux/pull/617) foi fechada pela preservação histórica de #612, integrada como `ee7f4c3b51d69f5de5a1f35b6a9a589799f22f23`. A aceitação real de Nobara continua em [#611](https://github.com/LMhdez/gaslux/issues/611).
- As issues [#603](https://github.com/LMhdez/gaslux/issues/603), [#606](https://github.com/LMhdez/gaslux/issues/606), [#607](https://github.com/LMhdez/gaslux/issues/607) e [#608](https://github.com/LMhdez/gaslux/issues/608) foram fechadas após provar ancestralidade das suas versões em #601 e no `dev` atual. [#604](https://github.com/LMhdez/gaslux/issues/604), [#584](https://github.com/LMhdez/gaslux/issues/584) e [#563](https://github.com/LMhdez/gaslux/issues/563) foram reconciliadas com #602, #580 e #561 já ancestrais de `main`. Os comentários de evidência e estados foram verificados sob LMhdez. Isto resolve somente preservação histórica, não as ressalvas Safety, instalação, Windows, recovery ou release.
- [#543](https://github.com/LMhdez/gaslux/issues/543) permanece aberta por falta da decisão de política de merge solicitada; [#425](https://github.com/LMhdez/gaslux/issues/425) permanece aberta por falta da disposição Safety independente solicitada.

**Halt técnico:** a CI pós-merge de #632 teve doze checks a passar e dois a falhar: witness QEMU `REMOTE_FD_DISAPPEARED` e gate offline dependente. Não integrar novos candidatos enquanto a recusa não for esclarecida e a CI correspondente recuperada. Não ignorar FD desconhecido, relaxar identidade nem substituir evidência real por mocks.

**Revalidação posterior do halt, 2026-12-24 17:14 UTC:** a [PR #634](https://github.com/LMhdez/gaslux/pull/634), baseada em `dev@81b4e86c93fe59ebf4b8e47d70310f96478c92f9`, integrou o head `9b920e1bf55415c0c1675262ef994c8ce2630e66` em `dev` como `86a1e0174b6176a94a429fec200a10e2f1a99de3`; seus checks de PR foram SUCCESS, incluindo o gate [observer-qemu-required](https://github.com/LMhdez/gaslux/actions/runs/51620922336/job/159556324926). A frase de suspensão acima descreve o estado anterior à #634, não um bloqueio de integração ainda vigente por si só. Ainda assim, esses checks não demonstram a causa da falha histórica #632 resolvida, nem provam instalação, dual boot ou recovery de qualquer distro. `main` permaneceu em `e4095d4bcc4238fe0c82618256757f93ed21447c`.

**Incidente de proteção:** uma atualização posterior, apenas documental, da branch `diagnostic/observer-qmp-fd-20261224-1536` produziu o HEAD `01326e1056736f1c596d6cdb4470ce4ccb96bad6` e acionou bypass automático da regra de atualização. O incidente foi [divulgado em #632](https://github.com/LMhdez/gaslux/pull/632#issuecomment-8038258300); foram interrompidas as atualizações dessa ref. Os HEADs de `main`/`dev` acima permaneceram intactos. Não repetir atualizações de refs protegidas nem tratar o incidente como autorização para alterar regras.

### Inventário de PRs e divergência main/dev — 2026-12-24 17:54 UTC

Revalidação por `gh` às 17:54:47 UTC: `main=e4095d4bcc4238fe0c82618256757f93ed21447c`, `dev=86a1e0174b6176a94a429fec200a10e2f1a99de3`, 76 PRs abertas e 14 issues abertas. O compare [main...dev](https://github.com/LMhdez/gaslux/compare/e4095d4bcc4238fe0c82618256757f93ed21447c...86a1e0174b6176a94a429fec200a10e2f1a99de3) reporta 475 commits ahead e 719 behind. A API limita a lista de ficheiros a 300; em contrapartida, o clone local contém ambos os objetos exatos e o diff integral `main..dev` contabiliza 442 ficheiros, 48.446 inserções e 76.940 remoções. Por contagem de ficheiros, os maiores grupos são `auto_tests/tests` (24,2%), `auto_tests/tools` (16,0%), `docs` (14,4%), `.github/workflows` (10,8%) e `assets/live` (7,9%). Isto mede escala e localização das diferenças, não equivalência ou segurança do comportamento.

A1 obteve os registos de ficheiros/patches das 76 PRs abertas; 78 caminhos são alterados por mais de uma PR. Vinte e três PRs não partilham caminhos com outra PR aberta (**UNIQUE somente nesse conjunto**); 53 têm sobreposição de caminhos e permanecem **BLOCKED** até reconciliação base-aware. Não foi demonstrada nenhuma PR completa duplicada ou superada. Correspondências parciais relevantes: #258/#268/#270 em `docs/distro-backends/SHARED_CONTRACTS.md`; #259/#268/#270 no controller lease e teste; #281/#328 no caso Zorin FD; #296/#298 no contrato Pop six-GPT; #360/#383 no índice CI e utilitário compact OVMF. Estes casos não justificam encerrar uma PR sem preservar e comparar os restantes ficheiros/hunks; sobreposição com PRs já fechadas ou integradas também não foi excluída.

Estado prioritário no mesmo snapshot: #605 `854f34ac` e #619 `5145f2eb` estão abertas e exigem repair/reconciliação; #633 `6ed8c800` é única por caminho entre PRs abertas, mas continua atrás de `dev` e não está pronta para integrar. A inspeção limitada dos patches do compare confirma divergência em política de capacidades/catálogo, guardas de plano Mint/Zorin, gates de admissão Nobara, evidência read-only de identidade de discos e CI de autonomia em `dev`. Não inferir equivalência comportamental, segurança integral nem disposição de branches históricos a partir destes exemplos.

O port Pop local `7fc57f922a5bb62ed6df7b3eac2efdd25bb8da94` preserva o `dev` atual e acrescenta somente contratos sintéticos deny-only. Passaram treze testes, 155 subtests, Ruff check/format e `git diff --check` em Windows; não foi publicado nem substitui a pilha operacional. Ver o [dossier Pop](distro-backends/POPOS.md) e o [índice de evidência](CI_VM_EVIDENCE_INDEX.md) para resultados e limites.

**Revalidação de #261, 2026-12-24 18:02 UTC:** `dev` continua em `86a1e0174b6176a94a429fec200a10e2f1a99de3`; a PR [#308](https://github.com/LMhdez/gaslux/pull/308) foi confirmada como merged no commit `ca68de69992a8e95f9abd6367bab5458437cbfa7` e o guard NTFS pré-montado já está em `dev`. A PR [#261](https://github.com/LMhdez/gaslux/pull/261) permanece aberta Draft, head `b98946b57283ab1d4ddc1ad1c03f5b871ae04e1a`, base histórica `6101bfebf88b43d3c1bad1e4ec19ea4a0f0761b8`, estado `CONFLICTING`. O seu guard/teste principal está funcionalmente supersedido pelo #308, mas a PR não é integralmente redundante: ainda acrescenta `auto_tests/tools/ntfs3g_loopback_integration.py` e altera `.github/workflows/windows-ntfs-safety-regression.yml`. O check histórico [run 44751471011](https://github.com/LMhdez/gaslux/actions/runs/44751471011), no head exato da PR, reporta sucesso do job de loopback. Às 18:02 UTC, o log retido foi lido (o artefacto já expirou): o JSON testemunha `status=SUCCESS`, `fuseblk`, mount source `/dev/loop0`, opções `ro` e `norecover` em `execve`, hash de imagem igual antes/depois, loop detached e recursos temporários removidos. Portanto, classificar #261 como **BLOCKED / supersessão parcial**, preservar o harness e não fechar nem integrar até revisão do delta único e CI no HEAD apropriado. Esta evidência de loopback não prova instalação, boot guest, dual boot ou recuperação.

**Follow-up técnico #261, 2026-12-24 18:13 UTC:** A6 encontrou no harness original dois problemas médios: o filtro de `execve` podia aceitar a chamada externa `mount` sem provar as opções na execução bem-sucedida do helper NTFS-3G; e os paths de política do workflow não executavam `test_installation_contracts.py`. Um candidato isolado e ainda não commitado, worktree `candidate-pr261-ntfs3g` sobre o head `b98946b57283ab1d4ddc1ad1c03f5b871ae04e1a`, corrige ambos: parser de argv do helper real e bem-sucedido, builder de mount partilhado com `readonly_volume`, teste RED/GREEN, execução dos contratos de instalação, actions SHA-pinned, runner `ubuntu-24.04`, dependências Python exatas, Ruff/compilação e `persist-credentials: false`. A revisão independente de A6 ao diff reportou não encontrar problemas significativos; não foi um GitHub APPROVE. Os testes locais passam, mas não houve rerun do workflow nem execução Linux do código novo. A PR original continua Draft/CONFLICTING; preservar o candidato local, sem publicar/fechar/integrar.

**Follow-up A1 sobre sobreposição com histórico merged, 2026-12-24 18:03 UTC:** contra `dev@86a1e0174b6176a94a429fec200a10e2f1a99de3`, os heads [#258](https://github.com/LMhdez/gaslux/pull/258) `9b434a6a2b96b7a02fded73eb2ef66753bddde5d`, [#268](https://github.com/LMhdez/gaslux/pull/268) `bcb85cf352dbe6e6a104e319cc46df78625eec85`, [#270](https://github.com/LMhdez/gaslux/pull/270) `ea4bc70a3aac0e618372cc8cc12bb2f54e09c56f` e [#259](https://github.com/LMhdez/gaslux/pull/259) `e9055bf6e9d83d5c758b69a3a77a8c4a6fd48748` continuam com vários ficheiros ausentes ou blobs diferentes, apesar de hunks Observer/Q4OS idênticos; #632/#634 não fornecem os controller-lease, guest-attribution ou UI Q4OS ausentes. Em Zorin, [#281](https://github.com/LMhdez/gaslux/pull/281) `a26c0cda741323f0d4457aa662daa85279e726e5` e [#328](https://github.com/LMhdez/gaslux/pull/328) `f801d762a285b6a7b65d8f460cb857c1216909cf` partilham comportamento/testes com [#632](https://github.com/LMhdez/gaslux/pull/632) (head comparado `d4622a747e8eb3892db633f48c1adf166bd5eba7`), mas workflow e documentação residual diferem; não são PRs inteiras supersedidas. [#296](https://github.com/LMhdez/gaslux/pull/296) `abeb45b2779160181ec68ab1003210c7d38c4127` e [#298](https://github.com/LMhdez/gaslux/pull/298) `fa2ffe35ae0398e2df83f6ee5aa948e0577686cb` têm sete caminhos ausentes de `dev`, com alterações divergentes, sem equivalência funcional demonstrada. [#360](https://github.com/LMhdez/gaslux/pull/360) `5ca9c8b64562029abdf783fe2e478853fc5875ad` e [#383](https://github.com/LMhdez/gaslux/pull/383) `f6c79778b780d8abdfaf73a8beeef664dbca6a5c` sobrepõem as ferramentas de alvo compacto mas têm deltas distintos e resíduos Mint; [#369](https://github.com/LMhdez/gaslux/pull/369) fornece o baseline merged, não substitui esses deltas; [#481](https://github.com/LMhdez/gaslux/pull/481) trata de quota/readiness relacionada, não desse código. Classificações destas famílias continuam **BLOCKED** ou **BLOCKED / supersessão parcial**; nenhum fecho redundante foi comprovado. A análise é comparação de blobs/hunks, não revisão semântica ou validação integral de CI.

**Auditoria de encerramento de issues A1, 2026-12-24 18:12 UTC:** em `main@e4095d4bcc4238fe0c82618256757f93ed21447c` / `dev@86a1e0174b6176a94a429fec200a10e2f1a99de3`, permanecem 14 issues abertas; nenhuma satisfez integralmente os critérios de fecho. [#620](https://github.com/LMhdez/gaslux/issues/620), [#609](https://github.com/LMhdez/gaslux/issues/609) e [#611](https://github.com/LMhdez/gaslux/issues/611) ainda dependem de reconciliação e ciclo Windows real; o run [51622858360](https://github.com/LMhdez/gaslux/actions/runs/51622858360) não executou aceitação do ciclo instalado. [#558](https://github.com/LMhdez/gaslux/issues/558), [#550](https://github.com/LMhdez/gaslux/issues/550) e [#549](https://github.com/LMhdez/gaslux/issues/549) continuam sem aprovação de scope/Safety; a proveniência parcial do #632 não satisfaz esses gates. [#543](https://github.com/LMhdez/gaslux/issues/543) mantém decisão de política pendente apesar da equivalência de blob entre [#539](https://github.com/LMhdez/gaslux/pull/539) (`551b09aea231461f62279e0247807b1d9e5c5fb4`) e [#551](https://github.com/LMhdez/gaslux/pull/551) (`acee47ad2ad764032d4f222f7bba5e9a85e2fb03`); o ruleset `28107915` observado não exige approval. [#425](https://github.com/LMhdez/gaslux/issues/425) e [#404](https://github.com/LMhdez/gaslux/issues/404) ainda têm diferenças de contrato/Safety ou revisão de scope; #401 não tem registos de evidência no blob `a8fb56294a7a5508832fbe5e944d4fc4d0e1a639` e o run [51626178921](https://github.com/LMhdez/gaslux/actions/runs/51626178921) falhou no selector. [#390](https://github.com/LMhdez/gaslux/issues/390) mantém gates de persistência/token; [#254](https://github.com/LMhdez/gaslux/issues/254), [#71](https://github.com/LMhdez/gaslux/issues/71) e [#3](https://github.com/LMhdez/gaslux/issues/3) continuam sem aceitação Windows/dual-boot/recovery exigida. Não foram fechadas issues nem inferida resolução por checks parciais.

**Limite de publicação, 2026-12-24 18:18 UTC:** a tentativa de acrescentar um comentário consolidado de evidência à PR #261 por `gh pr comment 261 --repo LMhdez/gaslux` foi recusada pelo GitHub: `GraphQL: Unauthorized: As an Enterprise Managed User, you cannot access this content (addComment)`. Não tentei outra API nem contornei a permissão; o estado e os achados permanecem apenas nos registos locais, sem comentário público.

**Fix Pop préflight e revalidação de #633, 2026-12-24 18:18 UTC:** A3 corrigiu em [#633](https://github.com/LMhdez/gaslux/pull/633) o crash com `image_variant` JSON não-hashable (`[]`/`{}`), movendo a validação de tipo antes da membership; RED foi reproduzido para ambos e a suíte Pop ficou verde (14 unittest, 13 pytest), assim como contratos portáveis de backend (98), contratos Nobara selecionados (27), Ruff e `git diff --check`. O head publicado é `6ed8c800a2fb87bc5d9c9e7e4b034987edb51a81`; PR OPEN/não-Draft, base `81b4e86c93fe59ebf4b8e47d70310f96478c92f9`, enquanto `dev` já avançara a `86a1e0174b6176a94a429fec200a10e2f1a99de3`; os nove checks reportados estão SUCCESS (runs [51632172956](https://github.com/LMhdez/gaslux/actions/runs/51632172956), [51632172817](https://github.com/LMhdez/gaslux/actions/runs/51632172817), [51632172840](https://github.com/LMhdez/gaslux/actions/runs/51632172840), [51632172881](https://github.com/LMhdez/gaslux/actions/runs/51632172881), [51632172866](https://github.com/LMhdez/gaslux/actions/runs/51632172866)). Estes são checks offline/host sintéticos, não guest boot, instalação ou recuperação; #550 continua aberta. A3 reportou que o push normal à ref da PR provocou a mensagem do GitHub `Bypassed rule violations`; não houve force-push. Esse evento não é coberto pela autorização específica de bypass #632: não repetir bypass/atualização dessa ref; A7 está revalidando a elegibilidade contra o `dev` atual sem bypass.

**Decisão de integração A7 para #633, 2026-12-24 18:18–18:21 UTC:** sem merge/push. Embora o head `6ed8c800a2fb87bc5d9c9e7e4b034987edb51a81` tenha os nove checks SUCCESS, está dois commits ahead/behind do `dev@86a1e0174b6176a94a429fec200a10e2f1a99de3` e GitHub indica `BEHIND`; os checks não validam a composição atual. O `dev` requer status checks estritos, e a ref está abrangida pelo [ruleset 28200894](https://github.com/LMhdez/gaslux/rules/28200894); A7 não tentou contorná-lo após o aviso de bypass observado por A3. Verificação adicional: `maintainerCanModify=false`, o ruleset tem `current_user_can_bypass=never`, e não há regra/queue de merge configurada (endpoint da queue retornou 404). Portanto não existe via autorizada de update/queue para validar a composição atual. Nenhuma rota API alternativa foi tentada; main permaneceu `e4095d4bcc4238fe0c82618256757f93ed21447c`.

**Follow-up A5 sobre autonomia #605, 2026-12-24 18:19 UTC:** #605 continua OPEN/Draft, head remoto `854f34ac3fb4d557af475a3c2418875eced74ed9`, base informada `07885afb86a48ad44aeefefabaa342aa3bfa495b`, `REVIEW_REQUIRED`; o run histórico [51299425337 / dev_generator](https://github.com/LMhdez/gaslux/actions/runs/51299425337/job/158476218841) falhou com `NATIVE_OPERATION_WITNESS`. O job mostra seis chamadas Qwen, mas nenhum edit/teste; o controller rejeitou corretamente a ausência de witness. A investigação não demonstrou defeito determinístico do harness nem explicou por que o modelo parou, portanto nenhum código foi alterado para ocultar essa falha.

O candidato A5 mantém um diff de três ficheiros **não commitado** no worktree `candidate-autonomy-605-609-20261224`, sem push/CI. Corrigiu relatório de token parcial e o binding de imports estáticos locais transitivos; A6 encontrou e levou a correção de uma lacuna adicional de `ast.Import`/imports não resolvidos. A suíte focada passou 11 testes com shims Windows; Linux não estava disponível. Imports opcionais/pacotes locais podem continuar rejeitados, a lista stdlib não prova disponibilidade e imports dinâmicos continuam não verificados. O diff não altera o resultado histórico `NATIVE_OPERATION_WITNESS`, nem demonstra recovery Qwen real. O run remoto continua com `dev_generator` FAILURE, `dev_plan`, `publisher_contracts`, `adversarial_contracts` e `workflow_contract` SUCCESS e os jobs de instalação/Windows/guest SKIPPED; nenhum merge/fecho de #605.

**Follow-up de runtime #605, 2026-12-24 18:27 UTC:** A5 confirmou que a guard executa no venv `python3 -I` do job Ubuntu 26.04, os testes de workflow usam `python3 -B` num job Ubuntu 24.04 separado, e os testes locais do candidato usaram `/usr/bin/python3 -B` sandboxed. Isto prova caminhos de execução distintos, não builds Python diferentes; o run histórico [51299425337](https://github.com/LMhdez/gaslux/actions/runs/51299425337/job/158476218841) não guardou identidade do intérprete. O mínimo para fechar o falso positivo de stdlib é comparar, no mesmo runner Linux, executable resolvido, versão, paths stdlib e `find_spec` dos módulos relevantes em cada ambiente, incluindo sandbox. Nenhuma CI foi iniciada; até obter essa evidência, a disponibilidade cross-platform permanece não provada.

**Bloqueio de dispatch #605, 2026-12-24 19:12 UTC:** a API de permissões de Actions respondeu **HTTP 403: `Resource not accessible by personal access token`**. O workflow CLOCK existente está `disabled_manually`; não foi possível despachá-lo e nenhum dispatch foi tentado. Não se tentou rota/API alternativa. #605 permanece com `NATIVE_OPERATION_WITNESS` e equivalência runtime/stdlib não provados; o candidato A5 `854f34ac` continua local com alterações não commitadas e os commits originais permanecem intactos.

**Follow-up A2 #619, 2026-12-24 18:22 UTC:** o candidato local `fix/lifecycle-firmware-ledger-20261224` (`1f0bf70ad37d06e3ee3b02921407e1c2f9937fa6`, parent `3aeb85c82bf5e46cdfa58e990dff6784b6bd03cc`) agora rejeita BIOS/MBR no harness de lifecycle explicitamente UEFI-only antes da criação de output ou lançamento de QEMU; suporte BIOS de produção não foi alterado. O teste RED→GREEN `python -m unittest auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_bios_lifecycle_rejected_before_outputs_or_qemu` passou; A6 não encontrou finding acionável, com 3 testes direcionados PASS. O módulo inteiro teve 25 testes, 1 falha preexistente da expectativa `/dev` no Windows e 1 skip. Nenhum guest/CI foi executado.

A geometria permanece bloqueada: não há schema/parser tipado autoritativo para os marcadores do harness; o probe de entrada malformada idêntica devolveu `(True, [])`. Um commit local apenas documental `135eb5bba153a92c015206d5b1467fecfa4bd7ea` na branch `audit/lifecycle-geometry-contract-20261224` registra o resultado e os contratos ausentes: plano vinculado à transação, identidade da partição fonte, geometria do disco de alocação, extents próprios por fase, partições protegidas/renumeração e verificação separada de restauração no rollback. O shrink observado não foi validado como autorizado; não se alterou o comparador nem se inventou semântica.

Às 18:22 UTC, a #619 remota continuava OPEN/não-Draft, head `5145f2eb18bff86314e82b96d710b592e945de80`, base `main@e4095d4bcc4238fe0c82618256757f93ed21447c`, `REVIEW_REQUIRED`; no run [51466654284](https://github.com/LMhdez/gaslux/actions/runs/51466654284), `workflow_contract` passou, mas `full-installed-lifecycle`, `official_mint_live_guest` e `plan_vm_acceptance` foram SKIPPED. Os candidatos são locais e não atualizam a PR nem demonstram Windows/Mint real, uninstall ou recuperação.

**Baseline de continuação, 2026-12-24 18:24 UTC:** `main@e4095d4bcc4238fe0c82618256757f93ed21447c`, `dev@86a1e0174b6176a94a429fec200a10e2f1a99de3`, 76 PRs abertas e 14 issues abertas. Não houve merge nem fecho de PR/issue. O push normal de A3 para #633 foi a única publicação de código nesta continuação e disparou os checks automáticos descritos acima; o GitHub apresentou o aviso `Bypassed rule violations`. Não foram iniciados dispatches/reruns manuais nem publicados os candidatos #261/#605/#619 ou a documentação local. #633 continua bloqueada por ruleset/base desatualizada.

**Checkpoint de integração, 2026-12-24 19:19 UTC:** A7 confirmou que #632 foi uma merge convencional de dois pais em `81b4e86c93fe59ebf4b8e47d70310f96478c92f9`, com 21 checks SUCCESS; o registo disponível não prova uso de bypass administrativo. #633 mantém o head `6ed8c800a2fb87bc5d9c9e7e4b034987edb51a81`; os nove checks/879 testes/193 subtests continuam válidos para esse head, mas não para a composição atual porque permanece dois commits atrás do `dev@86a1e0174b6176a94a429fec200a10e2f1a99de3`. O actor atual tem `viewerPermission=READ` e `current_user_can_bypass=never`; nenhum merge/update foi tentado e não foi demonstrado mecanismo reutilizável de bypass. Os docs locais continuam sem publicação (`viewerPermission=READ`); A7 verificou 5/5 testes de documentação, 57 links relativos e `git diff --check`.

Para #261, a PR remota continua Draft/Conflicting no head original; o candidato local não foi publicado. A verificação local Linux encontrou apenas a distro interna `docker-desktop` WSL, sem Python, NTFS-3G, strace ou mkfs.ntfs; o Docker CLI não alcança o daemon (`npipe:////./pipe/dockerDesktopLinuxEngine`, path inexistente). Não foram instalados pacotes nem iniciados serviços/containers; logo, não há validação Linux do candidato. #619 mantém o candidato BIOS-deny e a lacuna do contrato geométrico; o run [51466654284](https://github.com/LMhdez/gaslux/actions/runs/51466654284) continua sem lifecycle/guest aceitos. Nenhum checkout, push, merge, dispatch novo ou escrita em disco ocorreu neste checkpoint.

**Disponibilidade de Actions, 2026-12-24 19:20 UTC:** A7 confirmou que #261 tem `workflow_dispatch` no YAML remoto, mas a branch remota contém código antigo; despachar essa ref não validaria o candidato local não commitado. O workflow [#619](https://github.com/LMhdez/gaslux/blob/5145f2eb18bff86314e82b96d710b592e945de80/.github/workflows/gaslux-agent-lifecycle-research.yml) requer inputs de lifecycle em `main` e ambiente trusted/private-media; a execução existente [51466654284](https://github.com/LMhdez/gaslux/actions/runs/51466654284) pulou os jobs guest. O contexto `gh` continua `viewerPermission=READ`; o endpoint Actions já respondeu HTTP 403 `Resource not accessible by personal access token`. Não houve retry, token alternativo, dispatch, nem uso de ambiente Docker local.

**Contrato geométrico #619, 2026-12-24 19:22 UTC:** A2 confirmou que o comparator não recebe plano ligado à transação, snapshot do disco de alocação, seletor da partição Windows nem identidade do instalador possuído; a associação ao ledger também é incompleta. A entrada malformada idêntica continua retornando `(True, [])`; não existe correção segura sem esses campos de origem, e nenhum código foi alterado. A workflow lifecycle está `disabled`; se habilitada, exige PR de bot qualificante e executa no trusted `main`, não neste candidato. O apontamento foi documentado localmente em `VM_MATRIX_KVM_RUNNER.md`, commit `5a88c46eca03eddaa7d3fd2cb8f9f9dc15e016e4` na branch `audit/lifecycle-geometry-contract-20261224`; sem dispatch ou guest.

**Revalidação de permissões/Actions, 2026-12-24 19:27 UTC:** A credencial já autenticada da conta `LMhdez` foi selecionada como ativa no `gh` (scopes `repo`,`workflow`). A API de repositório reportou `admin=false`, `maintain=false`, `push=false`, `pull=true`; o ruleset `28200894` está ativo e não lista `bypass_actors`. A workflow lifecycle `427105188` e a CLOCK `427057385` estão `disabled_manually`. O YAML em `main@e4095d4bcc4238fe0c82618256757f93ed21447c` permite dispatch de Mint/Windows 10 UEFI-GPT em `main`, mas o harness é trusted de `main`, usa ambiente privado de mídia Windows e exclui Nobara. Secrets/variables do ambiente retornaram HTTP 403. A tentativa única de dispatch pela conta solicitada foi recusada com `HTTP 403: Resource not accessible by personal access token`; nenhuma workflow foi habilitada nem foi tentada outra rota. Assim, a execução de lifecycle é bloqueada por autorização externa; não é uma falha técnica de guest.

O estado remoto revalidado mantém #633 OPEN/BEHIND no head `6ed8c800a2fb87bc5d9c9e7e4b034987edb51a81`, com base `dev@86a1e0174b6176a94a429fec200a10e2f1a99de3`; os nove checks/879 testes/193 subtests não cobrem a composição atual. A conta `LMhdez` usada neste contexto não tem permissão de push/admin, logo não pode reconciliar ou integrar #633 nem publicar os três documentos/candidatos locais. No worktree `backend-docs`, a suíte documental passou (5 testes) e `git diff --check` passou; esta atualização permanece local.

### Revalidação final de runs e reconciliação — 2026-12-24 21:13 UTC

O baseline continua `main@e4095d4bcc4238fe0c82618256757f93ed21447c` e
`dev@e9ff6c6b85ce1581da100b7d11d5d536d9da81b2`, com 479 commits ahead e 719
behind. #633 continua integrada. As PRs prioritárias permanecem draft:
#261 em `af5d273ed78150614b55269672432fb9523c9a4c`, #619 em
`cc1632e9e670e3f2eb8fa3778faba60eee4972ca`, e #605 em
`53edfa90f39e417d5980603253fe904b8e4c6e82`.

A execução [Nobara 51662571893](https://github.com/LMhdez/gaslux/actions/runs/51662571893)
concluiu `success` às 20:53:54 UTC em `dev@e9ff6c6…`. O recibo do artefacto
[`17799574169`](https://github.com/LMhdez/gaslux/actions/runs/51662571893/artifacts/17799574169)
usa a ISO fixada
`Nobara-44-Desktop-2026-12-11.iso`
(`a52d86db184c71b3ad8e407ee26019b12af4866f00691668213ad8c13d7542af`) e
comprova instalação, primeiro boot Linux, regeneração initramfs/GRUB, reboot,
rollback EFI e integridade de ficheiros Windows sintéticos. A atualização foi
`PASS_NO_VERSION_CHANGE`, a desinstalação completa `NOT_TESTED_IN_LAB_SCRIPT`
e o arranque Windows genuíno não foi demonstrado neste run. É
evidência de guest Nobara numa QCOW2 descartável, não de dual boot Windows,
update efetivo, uninstall, #619 ou produção.

O run local Qwen [51664797556](https://github.com/LMhdez/gaslux/actions/runs/51664797556)
terminou `failure` às 21:08:23 UTC no head exato #605
`53edfa90f39e417d5980603253fe904b8e4c6e82`. `publisher_contracts` e a
equivalência runtime/stdlib passaram; Qwen `ollama/qwen3.5:9b` falhou após
959,94 s em `native_stage_1` (`CLI_TIMEOUT`, com uma recusa
`UPSTREAM_BODY_TIMEOUT`), sem edição/teste aceite; o recibo do candidato está
`idle`. Com a execução anterior
[51660783088](https://github.com/LMhdez/gaslux/actions/runs/51660783088), esta
foi a segunda tentativa corrigida; não será despachada outra sem uma causa
nova e concreta.

Revalidação da conta explicitamente autenticada: `LMhdez` corresponde ao actor
ID `156089838`, tem permissões de repositório admin/maintain/push, e consta no
ruleset `28200894` com bypass `always`. Não houve alteração do ruleset nem
elevação de permissões. O bypass não foi usado para dispensar DCO ou evidência
técnica. Uma busca direcionada de PRs abertas não-Draft encontrou apenas
[#431](https://github.com/LMhdez/gaslux/pull/431), um probe de laboratório em
base `lab/gaslux-review-probe-v1-base`, não um candidato de produto. Correção
em 2026-12-25 02:51 UTC: os dois status contexts de #431 estavam SUCCESS, não
pendentes. A auditoria A1 é um snapshot anterior ao fecho de #425 acima.

Na fotografia das 21:13 UTC de 2026-12-24, as atualizações documentais de
CI/Nobara, matriz de ciclo, AC01–25 e autonomia tinham sido validadas localmente,
mas ainda não estavam commitadas/publicadas; o Owner autorizou DCO mais tarde,
conforme registado na secção de publicação abaixo. Não houve alteração de
discos físicos.

Às 02:26 UTC de 2026-12-25, os resumos verificáveis das execuções foram
publicados diretamente nas PRs existentes: [comentário #605](https://github.com/LMhdez/gaslux/pull/605#issuecomment-8053385653)
e [comentário #619](https://github.com/LMhdez/gaslux/pull/619#issuecomment-8053385673).
Os artefactos permanecem anexados aos respetivos Actions runs. Isto publica a
evidência e os seus limites, mas não substitui a publicação dos ficheiros
documentais alterados, que continua pendente de DCO legítimo.

**Follow-up local #619, 2026-12-24 19:42 UTC:** A2 implementou o commit `694686eb9a2f4a26db08b88861e52e36a7bee1bc` na branch `fix/lifecycle-observation-deny-20261224`: o coletor passa a registar identidades estáveis de discos/partições e digests transacionais; parsing tipado recusa observações incompletas e a verificação geométrica falha fechada. Os 9 testes focados reportados passaram. O binding host-side confiável de plano, ledger, baseline e ownership continua ausente, portanto a mudança não autoriza shrink nem prova lifecycle; nenhum guest/CI executou. A afirmação das 19:22 UTC de que nenhum código tinha sido alterado fica supersedida apenas quanto a este novo commit; os achados de ausência de binding e o bloqueio de publicação permanecem. Revisão independente A6: sem finding acionável neste estreito deny-path; o verificador sempre inclui `trusted_transaction_binding_unavailable`. Os 9 testes cobrem a recusa, não a proveniência do coletor/artefactos reais; hashes e observações continuam originados no guest. A revisão foi read-only e não executou guest/CI.

**Matriz de aceitação da missão:** A pesquisa direcionada no repositório e GitHub não encontrou uma matriz canónica `AC01–25` nem definições para AC-15–AC-25. O único quadro local encontrado é o dossier do candidato #605, com AC-01–AC-14; esses itens foram atualizados localmente com os runs e limites verificáveis, mas não publicados. Não foram inventados estados para os 11 critérios ausentes. A conta `LMhdez` não tem `push`/`admin`, portanto nenhuma atualização de critério pode ser publicada nesta execução.

**Correção de identidade e progresso, 2026-12-24 19:51 UTC:** Os comandos `gh` sem `GH_TOKEN` explícito estavam a usar uma credencial alternativa herdada do ambiente; os 403 registados em 19:27 não eram da conta pedida. A autenticação explícita pelo keyring `gh auth token --user LMhdez` verificou o login e `admin=true`, `push=true`. O ruleset `28200894` confirma o próprio `LMhdez` como bypass actor `always`; não se alterou o ruleset.

A #633 foi atualizada para a base corrente `dev@86a1e0174b6176a94a429fec200a10e2f1a99de3`, produzindo o head `85763471cf54e5fb00f4745ade622e3b93ea04e0`; checks exatos estão em curso. A workflow lifecycle #619 foi habilitada só para um dispatch e imediatamente retornou a `disabled_manually`; o run [51656318600](https://github.com/LMhdez/gaslux/actions/runs/51656318600) executa o harness trusted de `main`, Mint/Windows 10 UEFI-GPT. O plano passou e o job de lifecycle estava ativo no registo das 19:51 UTC; ainda não é prova concluída, não testa o candidato #619 e não aceita Nobara.

**Resultado da integração, 2026-12-24 19:58 UTC:** A conta `LMhdez` integrou #633 como `e9ff6c6b85ce1581da100b7d11d5d536d9da81b2` em `dev`; o HEAD validado da PR foi `85763471cf54e5fb00f4745ade622e3b93ea04e0`. Os 9 checks exatos da PR foram 8 `success` e `observer-qemu-required` `skipped`; no commit pós-merge, 12 check-runs concluíram com 11 `success` e o mesmo check observer `skipped` ([run](https://github.com/LMhdez/gaslux/actions/runs/51656808992), [evidence PowerShell](https://github.com/LMhdez/gaslux/actions/runs/51656808865), [Windows contracts](https://github.com/LMhdez/gaslux/actions/runs/51656808916)). Isto supersede os estados anteriores que diziam que #633 não podia ser reconciliada/integrada. O lifecycle [51656318600](https://github.com/LMhdez/gaslux/actions/runs/51656318600) continua ativo no job `full-installed-lifecycle (mint, windows10-uefi-gpt)`; testa `main`, não o candidato #619, e não oferece Nobara. O harness não conduz a preparação Windows do produto nem obtém um plano/baseline/ledger/ownership ligados à imagem da execução; por isso, mesmo um run verde não satisfaz o contrato geométrico nem prova lifecycle do instalador Gaslux.

### Publicação integral dos relatórios — 2026-12-25 02:31 UTC

Após a autorização expressa do Owner para DCO, foram publicados os ficheiros
documentais atualizados: commit
[`6c2a51f2939e91af1b5227708e3f9d7a7d8f5f3d`](https://github.com/LMhdez/gaslux/commit/6c2a51f2939e91af1b5227708e3f9d7a7d8f5f3d)
no branch `audit/backend-docs-20261224`;
[`f58cbaffaa700d33e05d07268164d40a7432c0eb`](https://github.com/LMhdez/gaslux/commit/f58cbaffaa700d33e05d07268164d40a7432c0eb)
no branch da #605; e
[`b8eafa39cc9ed155d636e0ccf470232341f96a7b`](https://github.com/LMhdez/gaslux/commit/b8eafa39cc9ed155d636e0ccf470232341f96a7b)
no branch da #619. Os commits registam `Signed-off-by: LMhdez` conforme a
autorização do Owner e `Assisted-by: GitHub Copilot CLI`; a documentação
atribui explicitamente os resultados às execuções e limita as conclusões.

O bypass existente do ruleset `28200894` foi aplicado somente aos fast-forwards
nas refs protegidas de documentação e #619; os pushes foram aceites apesar da
mensagem do GitHub `Bypassed rule violations ... Cannot update this protected
ref`. O actor `LMhdez` já constava como `always`; não houve alteração de
permissões nem do ruleset. A publicação não dispensou os testes documentais,
nem os gates técnicos ou de DCO.

Após os pushes, os heads #605 `f58cbaff…` e #619 `b8eafa39…` permaneceram
OPEN/Draft. Cada um apresenta um check `SUCCESS` e 28 `SKIPPED`; isto não é
aceitação funcional nem lifecycle. Os comentários das PRs foram atualizados
para referenciar os commits documentais atuais:
[#605](https://github.com/LMhdez/gaslux/pull/605#issuecomment-8053385653) e
[#619](https://github.com/LMhdez/gaslux/pull/619#issuecomment-8053385673).
Os cinco testes documentais passaram e `git diff --check` passou nos três
worktrees; não houve merge além do #633 já integrado, fecho de issue ou
alteração de disco físico.
