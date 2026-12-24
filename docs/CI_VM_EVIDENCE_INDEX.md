# Gaslux — índice de GitHub Actions, QEMU e níveis de evidência

> Inventário de referência: 2026-11-22 UTC. Obtido por inspeção dos **19 workflows existentes em dev** e de YAMLs referenciados nas PRs históricas/abertas. Não é uma garantia de execução recente, nem um inventário completo de todas as branches antigas. Para cada trabalho, ler o YAML **no HEAD exato da PR** e os scripts chamados; vários títulos mencionam QEMU sem executar um guest.

## Mint — contratos históricos locais, sem admissão (2026-12-24 UTC)

**Candidato local apenas**, baseado em `dev@81b4e86c93fe59ebf4b8e47d70310f96478c92f9`. As referências abaixo preservam a proveniência; o candidato não integra a ancestralidade Git dessas PRs nem implica que os seus diffs completos foram portados ou possam ser fechados:

| Fonte histórica aberta | HEAD observado | Relação e âmbito efetivamente portado |
|---|---|---|
| [#204](https://github.com/LMhdez/gaslux/pull/204) | `11b44063dd14e8c88f962043520e26d9dde14841` | Cadeia anterior independente. Validador histórico adaptado como fixture de testes sintéticos, sem CLI, e regressões associadas; **não** o workflow, guestfs ou prova operacional. Uma recusa local de marcadores fora de ordem é uma alteração explícita face à fonte. |
| [#271](https://github.com/LMhdez/gaslux/pull/271) | `1340b7d17fa2ad32135a0b8fefb36557f098b568` | Parte da cadeia sobre #260; apenas aritmética de capacidade A/B derivada, não os clones, checkpoint, restauro ou preparação de guests. |
| [#274](https://github.com/LMhdez/gaslux/pull/274) | `62e70e14e0730984ce959f049852d0bc79f4cba2` | Descende de #271; gates F-01/F-02 e limites de boot **não portados**. |
| [#276](https://github.com/LMhdez/gaslux/pull/276) | `3cae6646cb10d14b02dafdabb7f205105d65391a` | Irmã de #278 sobre #274; apenas regras sintéticas comuns de inventário/caminho foram derivadas. Não se preserva aqui a implementação integral ou o workflow. |
| [#278](https://github.com/LMhdez/gaslux/pull/278) | `7b8954a51b8c68819a4dc57358f17df74aee00fa` | Irmã de #276, com reconciliação funcional historicamente documentada e fase adicional após Windows B; apenas classificação de inventários das quatro fases, sem gate nem autenticação de predecessores. A cabeça #276 não é ancestral Git de #278. |
| [#330](https://github.com/LMhdez/gaslux/pull/330) | `bccba7a2e61039e0efabf02d212dbb78b522d5a0` | Descende de #278; apenas comparação sintética de janelas e testes parciais. Aquisição guestfs, verificação de identidade/detachment, publicação e RCA operacional **não portados**. |
| [#336](https://github.com/LMhdez/gaslux/pull/336) | `902d61b0b9ebf7d477c78bcfc9ad2a626b1460b7` | Descende de #278; correção FD de M-278-01 **não foi portada**. [Safety aprovou offline deny-only nesse SHA](https://github.com/LMhdez/gaslux/pull/336#issuecomment-7080614125), não neste candidato. |
| [#340](https://github.com/LMhdez/gaslux/pull/340) | `974f056edf8d8b46805057ce0dd9ab1c597e2319` | Descende de #336; oracle independente M-278-01 A–E e workflow **não portados**, pois dependem do módulo real. [GREEN histórico](https://github.com/LMhdez/gaslux/actions/runs/45033155848) não valida este extrato. |
| [#350](https://github.com/LMhdez/gaslux/pull/350) | `f24e33fbdcfeb442bc37a49bc39797181c68a5f3` | Descende de #336; apenas casos aritméticos de capacidade/quota derivados. Testes QCOW2 de restauro, F-01/F-02/F-03 integrados e workflow **não portados**. |

O [M-278-01](https://github.com/LMhdez/gaslux/pull/278#issuecomment-7080154343) do predecessor hash/JSON e a correção #336 permanecem evidência de versões históricas, não garantias deste extrato. A classificação local de inventário não lê nem autentica predecessores, não produz gate nem autoriza guests. A aritmética recebe números sintéticos do chamador: `CAPACITY_ONLY` não é `PASS` operacional nem prova filesystem, quota, identidade ou admissão. A comparação de offsets recebe funções leitoras do chamador, não autentica a fonte e não atribui causa ou escritor. O fixture de #204 usa leituras por pathname sujeitas a corrida e hashes fornecidos sem proveniência autenticada; não deve validar evidência não confiável nem suportar decisão de boot. Na fonte #204, o comentário exige ordem dos seis marcadores Windows e o produtor emite-os nessa ordem, mas o validador histórico só contava ocorrências: um log sintético reordenado e re-hashado foi aceite. O fixture local agora recusa essa ordem incorreta; esta correção não altera a PR de origem nem autentica o log.

A comparação local das ASTs confirmou os corpos copiados de #204, exceto a recusa adicional de ordem; as regras de caminho, fases e classificação de inventário correspondem à #278 reconciliada, e o algoritmo de offsets à #330 (com exceção/tipo de erro local diferente). A aritmética #271 foi comparada em seis casos sintéticos de fase/espaço/quota, sem medir filesystem ou executar QEMU; os rótulos locais são intencionalmente não operacionais. Estas comparações não abrangem os gates e recursos explicitamente omitidos acima.

Neste Windows local, `python -B -m unittest auto_tests.test_windows_mint_cow_boot_evidence auto_tests.test_mint_historical_contracts -v` passou 26 testes e omitiu um por falta de privilégio para symlink. São testes de ficheiros/bytes sintéticos, não houve QEMU, guest ou dispositivo. Não foram importados os diffs bloqueados #360/#383/#388; [F-383-01/02 e o incidente de bypass de proteção](https://github.com/LMhdez/gaslux/pull/360#issuecomment-8036639452) permanecem abertos. Este candidato não altera produção, catálogo ou autoridade de escrita, não é uma aprovação Safety e não permite incluir Mint no merge agrupado.

**Limite concreto do hardening local separado de #383, análise estática:** o relatório e as cópias de firmware usam descritores fixados, mas o mesmo fixture ainda faz `interrupted.qcow2.write_bytes(...)` por pathname sem criação exclusiva; um processo malicioso com o mesmo UID e acesso ao diretório pode colocar antes um hardlink para um ficheiro gravável fora da raiz do fixture, causando truncagem/escrita nesse inode. `overlay.unlink()` seguido de `overlay.write_bytes(...)` também deixa janela de substituição. Não é só uma questão de autenticidade: são potenciais escritas fora da raiz pretendida. Isto pressupõe tal processo concorrente e permissões sobre o alvo, não demonstra ataque na CI nem escalada de privilégio; não foi executado QEMU nem reproduzida a escrita nesta avaliação. O cleanup pathname continua sujeito a substituição de diretório. A avaliação não fecha nem dispensa F-383-01/02 ou o incidente de bypass.

**Bloqueio de integração em dev:** no commit `81b4e86c93fe59ebf4b8e47d70310f96478c92f9`, o [check Observer QEMU](https://github.com/LMhdez/gaslux/actions/runs/51611801408/job/159525776544) falhou em `test_different_real_qemu_process_cannot_claim_peer` com `REMOTE_FD_DISAPPEARED`; o [check offline dependente](https://github.com/LMhdez/gaslux/actions/runs/51611801408/job/159526468970) também falhou por recusar o gate QEMU falhado. Não há PR nem atualização de ref para este candidato enquanto o gate não for restaurado e revisto.

## Nobara 44 — ciclo experimental UEFI/GPT

- **Integração de acompanhamento #612**: o diff documental/de critérios foi integrado em `dev` no commit `ee7f4c3b51d69f5de5a1f35b6a9a589799f22f23`, a partir do HEAD `1123ede00dde91ed0bf248c313506834ad0c1a7d`. Os dez checks do HEAD da PR e os dez checks pós-merge passaram; esta integração não acrescenta evidência de VM ou de Windows genuíno. [PR #612](https://github.com/LMhdez/gaslux/pull/612) · [Checks do commit integrado](https://github.com/LMhdez/gaslux/commit/ee7f4c3b51d69f5de5a1f35b6a9a589799f22f23/checks)
- **Candidato #601** `b1f011dd7db8d5df8a7c075e7fec188409643567`. O job `158726882743` registou instalação e arranque nativo sem ISO, com raiz ext4 em `/dev/vda4`. O `boot_id` mudou de `cc3a194b-a35b-4078-827e-2fafdb565b9b` para `fa459e26-1355-41c1-bdd9-c7082d0771af` após regenerar initramfs e GRUB. O rollback EFI e a preservação dos ficheiros Windows sintéticos passaram. A atualização ficou em `PASS_NO_VERSION_CHANGE`, a desinstalação em `NOT_TESTED_IN_LAB_SCRIPT` e o Windows genuíno em `BLOCKED`. O SHA-256 do ZIP registado pelo GitHub é `6904ca08209f99b104bc4ac91171958f4dc74ce99e8001506bb184b3c7da34aa`. [Execução](https://github.com/LMhdez/gaslux/actions/runs/51374249623/job/158726882743) · [Artefacto](https://github.com/LMhdez/gaslux/actions/runs/51374249623/artifacts/17680024258)
- **Pós-merge** `6420463b88dca15ce8442049f749ffcfc0e461e5`. Os dez checks publicados passaram. A prova de ciclo acima pertence ao candidato da PR. [Checks pós-merge](https://github.com/LMhdez/gaslux/commit/6420463b88dca15ce8442049f749ffcfc0e461e5/checks)
- **Preflight Windows 11** em `main@07885afb86a48ad44aeefefabaa342aa3bfa495b`. O runner `ubuntu-24.04` tinha quatro CPUs, 15 701 MiB de RAM, KVM disponível e 92 259 740 KiB livres no preflight. O job verificou por SHA-256 a mídia privada recebida por R2 e criou um overlay QCOW2 de 80 GiB virtuais. O recibo contém `media_verified_overlay_ready` e `boot_verified: false`. O SHA-256 do ZIP registado pelo GitHub é `555494d384e45572282477495050d2db084d3c4cb45ce09547b1a62a621b0f13`. O último ciclo Windows de referência parou no arranque UEFI antes de `GASLUX_WIN_READY`. A integração protegida da correção do harness e o recibo genuíno do convidado continuam pendentes. [Preflight](https://github.com/LMhdez/gaslux/actions/runs/51416742179/job/158874694229) · [Artefacto](https://github.com/LMhdez/gaslux/actions/runs/51416742179/artifacts/17697333096) · [Ciclo Windows de referência](https://github.com/LMhdez/gaslux/actions/runs/51162161017) · [Dependência #602](https://github.com/LMhdez/gaslux/pull/602)

### Ensaios anteriores

O [ensaio Nobara](../.github/workflows/gaslux-nobara-live.yml) usa o harness QEMU/OVMF de Q4OS e Mint para iniciar a ISO Desktop fixada por tamanho e SHA-256 e executar o [harness de ciclo de vida](../auto_tests/tools/gaslux_nobara_vm_lifecycle.py) em QCOW2 descartável. O baseline histórico apenas de arranque live até login série foi comprovado no run [#51165530850](https://github.com/LMhdez/gaslux/actions/runs/51165530850) (artefacto `17593393614`, `ebbe5e2`). Em 2026-12-23 UTC (PR `#601`, commit `b736e8b`), o run [#51356592926](https://github.com/LMhdez/gaslux/actions/runs/51356592926) (artefacto `nobara-live-boot-evidence`, `nobara-lifecycle-report.json`) comprovou em VM QEMU/OVMF/KVM descartável: `install: PASS`, `linux_first_boot: PASS` (`bootId: 544ab9ca-8225-44bd-aefa-cea9e6ebdaa0`, `/dev/vda4` ext4), `initramfs_grub_regen: PASS`, `package_update: PASS_NO_VERSION_CHANGE` (`nobara-release-44-8.fc44.noarch`), `post_update_reboot: PASS` (`bootId: fd7b112d-53f7-4360-8297-3917e5325d01`), `efi_rollback: PASS` (`full_uninstall: NOT_TESTED_IN_LAB_SCRIPT`) e `windows_fixture_integrity: PASS`. O arranque genuíno de Windows (`genuine_windows_boot` / `windows-return`) e a desinstalação completa em disco Windows real permanecem **BLOCKED** por dependência externa da mídia base Windows privada (`gaslux-private-windows-media` / `gaslux-vm-matrix.yml` restrito a `refs/heads/main`). A identificação da edição e os contratos estão no [dossier Nobara](distro-backends/NOBARA.md). O resultado de cada execução pertence ao check do HEAD correspondente da PR.

## MINT-LEAN-VM-DESIGN-01 — topologia compacta não admitida (22-11-2026 UTC)

[Despacho Supervisor #7083475088](https://github.com/LMhdez/gaslux/pull/350#issuecomment-7083475088); [relatório técnico na PR #350 #7083591119](https://github.com/LMhdez/gaslux/pull/350#issuecomment-7083591119). **Estado = BLOCKED_SAFETY (pré-admissão, sem quota/restore/Windows comprovados), não BLOCKED_CAPACITY medido para o desenho compacto.** A PR #350 mantém sem alterações o bloqueio forense A/B: seis QCOW2 de 128 GiB exigem 867710795776 bytes; o runner histórico [#45036462842](https://github.com/LMhdez/gaslux/actions/runs/45036462842) tinha 91273920512 bytes e quota não observável. Estes números não são mínimos para Windows+Mint no mesmo disco.

**Proposta B apenas condicional:** uma VM QEMU/OVMF, 56 GiB virtuais (60129542144 bytes), um Windows 10 GPT baseline imutável, um overlay e OVMF_VARS privados, ISO Mint autenticada. Orçamento hipotético de pico de 84 GiB (90194313216 bytes), composto por teto de overlay 57 GiB, baseline <=13 GiB, ISO Mint <=3 GiB, scratch 2 GiB, logs 1 GiB, recuperação 8 GiB. **Os limites de baseline/overlay/scratch e a quota não foram medidos**, logo não existe prova de que caiba nos ~85 GiB históricos, nem débito/shortfall real quantificável. A fase de ISO Windows/derivada deve ser medida separadamente e não pode coexistir com a fase Mint sem novo orçamento. Uma imagem esparsa não é prova de limite.

**Primeiro gate:** inexistem no âmbito desta execução um runner B com quota efetiva, baseline Windows 10 autenticado e congelado, limite de crescimento verificável, write-set e restauro positivo de overlay+OVMF; sem isso o GASLUX-SAFETY não pode emitir LEAN_VM_ADMITTED. Windows ISO/licença e GPT/ESP/BCD/WinRE também não estão autenticados. A alternativa Mint-only é recusada pelo contrato atual `assets/live/libertix-install-main.sh`: carrega plano preparado no Windows e exige NTFS/offsets do manifesto. O [Mint Live workflow](../.github/workflows/mint-223-live-ovmf-boot.yml) continua prova Live somente, não uma instalação no disco.

**Desenvolvimento concorrente observado:** `dev@3b61b1e767883df89626442db21de794ce12e208` adicionou `windows10-vm-host-capacity.yml` e `windows_vm_host_capacity.py`, um preflight host **read-only** que ainda passa `--required-bytes 867710795776` (orçamento A/B) e nunca afirma admissão/boot; **não** é execução nem medição específica da topologia B. Não foi alterado nem contornado nesta missão.

**Próxima ação:** medir em runner selecionado a quota efetiva, QEMU fully allocated upper bounds, baseline real, picos de fases e testar restauro descartável; depois pedir avaliação Safety antes de qualquer Guest write. Nenhum novo workflow, PR, instalador, snapshot, Guest boot ou ação em disco físico foi executado nesta missão. Nível de evidência `DESIGN/STATIC`; `windows_boot_verified=false`, `gaslux_mint_install_verified=false`, `mint_boot_without_iso=false`, `windows_recovery_verified=false`.

## 2026-11-22 UTC — Compact owned 60-GiB QCOW2 allocation (PR #369)

[PR #369](https://github.com/LMhdez/gaslux/pull/369) implements a **real disposable QEMU target-disk allocation**, not an installer demonstration. [Action #45055079757](https://github.com/LMhdez/gaslux/actions/runs/45055079757) at candidate HEAD `f0aa0554b482087aecbc4593f5b3ac1ebb6b1d7c` **SUCCESS**: runner measured `94,835,286,016` free bytes, created and independently inspected a `64,424,509,440`-byte virtual QCOW2 (`60 GiB`), initial physical allocation `200,704` bytes, with no backing file, private owned temp directory and cleanup. Provisional physical planning envelope `80 GiB`, target ceiling `85 GiB`. This is a **different unadmitted experimental profile**, not the 56-GiB/84-GiB conditional Mint lean design described above. Neither profile enforces a physical quota or authenticates a Windows baseline. Artifact: [compact-ovmf-target-evidence](https://github.com/LMhdez/gaslux/actions/runs/45055079757/artifacts/14766164972). **Evidence level: REAL_QCOW2_ALLOCATION_ONLY** — no QEMU guest started; Windows/Mint installation, co-boot, updates, snapshot restore and Windows recovery are unproven. All guest writer/admission flags are **false**. Complementary to merged capacity-only PR #368; does not supersede its measurements.

**Preflight adicional sobre runner real (22-11-2026 18:24–18:25 UTC):** [Actions #43974311441 — attempt 2](https://github.com/LMhdez/gaslux/actions/runs/43974311441), job `137307884579`, executado novamente a partir do HEAD **histórico** `897648a01214f58ca185b491b6a06f7ced8f8b15` da branch Windows feasibility. Runner `ubuntu-24.04` (Ubuntu 24.04.5; image `20261116.133.1`); relatório `windows-x64-guest-host-readiness`, artefacto `14766706999`: `readyForWindows10X64Guest=false`, `ok=false`, bloqueio **`hardware KVM acceleration unavailable or denied on hosted runner`**. Os jobs de metadados Microsoft e de identidade do Windows runner passaram, mas **não houve download de ISO, guest, checkpoint, teste de overlay ou boot Windows**. O script histórico verifica apenas um limiar de 28 GiB livres e **não publica capacidade/quota em bytes do B**. KVM negativo não exclui TCG; possibilidade de completar Windows Setup por TCG no limite de tempo continua sem evidência. Esta leitura acrescenta-se à proposta B existente; **não altera** o orçamento A/B #350 nem representa `BLOCKED_CAPACITY` para B. O workflow concorrente `windows10-vm-host-capacity.yml` em `dev` usa `--required-bytes 867710795776`, logo mede A/B, não valida automaticamente o pico compacto.

## Manutenção contínua do índice GitHub Actions / VMs

**Rever e atualizar este índice** quando um workflow/branch de laboratório for criado, modificado, integrado ou encerrado, ou quando uma Action trouxer uma nova prova material. Confirmar o YAML e os scripts de `dev` **e do HEAD de PR relevante**, condições `if`, permissões, `workflow_dispatch`, resultados de cada job, SKIPPED, consents, artifacts e dados de boot. A contagem de 19 workflows abaixo é um **instantâneo de 22-11-2026**, não uma consulta dinâmica.

A atualização deve trazer data UTC, SHA exato, PR e URL da execução, tipo de prova (CONTRACT / SYNTHETIC_DISK / QEMU_PROTOCOL / LIVE_GUEST / INSTALLED_GUEST / WINDOWS_GUEST / SHARED_DISK_DUAL_BOOT / RECOVERY), bloqueios, limitações e regressões. O Integrador mantém coerência pós-merge; os agentes Backend, Safety e Observer atualizam as linhas da sua competência. `qemu-img` não implica guest boot e a palavra QEMU num workflow não substitui uma observação real.

Não voltar a executar QEMU apenas para mudar a data de documentação. A atualização é obrigatória nos eventos relevantes, **não um monitorizador autónomo**. Consultar [AGENTS.md](../AGENTS.md), [AI_POLICY.md](../AI_POLICY.md) e o [manual histórico](AGENT_HISTORICAL_PLAYBOOK.md).

### Core / PR #361 — proveniência do laboratório, sem VM (22-11-2026)

**Atualização de integração — CORE-361-DEV-INTEGRATION-01, 22-11-2026 UTC:** A [PR #361](https://github.com/LMhdez/gaslux/pull/361) foi integrada com método `merge` em `dev` no commit [`6129f9cc4b92617d35a4bb5ba47b69c201bbd43a`](https://github.com/LMhdez/gaslux/commit/6129f9cc4b92617d35a4bb5ba47b69c201bbd43a) (parentes: `dev@119b35a4fbc6e74e72171ac4794e37123cfe1b7f` e HEAD Safety `302f4f02e2968428bfd4c2e4bbf1d8e15582c0a7`). **F-361-01/F-361-02 CLOSED**, [Safety #7082951550](https://github.com/LMhdez/gaslux/pull/361#issuecomment-7082951550) = `SAFETY_APPROVED_NON_WRITER`; [delegação Supervisor #7082985320](https://github.com/LMhdez/gaslux/pull/361#issuecomment-7082985320). Os **12/12** blobs da PR #361 no merge igualam o HEAD aprovado e os **9/9** blobs da PR [#363](https://github.com/LMhdez/gaslux/pull/363) igualam o `dev` anterior, incluindo a sua atualização documental. A distinção das provas é fundamental: esta integração é non-writer e **não** demonstra instalação Mint nem recuperação Windows.

**CI pós-merge, no SHA `6129f9cc`, 6/6 SUCCESS (push em `dev`):** [GPT identity #45051151896](https://github.com/LMhdez/gaslux/actions/runs/45051151896), [media read-only #45051151914](https://github.com/LMhdez/gaslux/actions/runs/45051151914), [multidistro contracts #45051152082](https://github.com/LMhdez/gaslux/actions/runs/45051152082), [GPT FD Safety #45051151973](https://github.com/LMhdez/gaslux/actions/runs/45051151973), [CachyOS evidence #45051151959](https://github.com/LMhdez/gaslux/actions/runs/45051151959) e [Windows recovery evidence #45051151886](https://github.com/LMhdez/gaslux/actions/runs/45051151886). **Cinco checks exatos pré-merge** `source-identity-offline`, `windows-wpf-build`, `evidence-python`, `evidence-powershell`, `Windows recovery evidence rules` completaram SUCCESS no HEAD `302f4f02`: [Core #45049176083](https://github.com/LMhdez/gaslux/actions/runs/45049176083), [CachyOS #45049176040](https://github.com/LMhdez/gaslux/actions/runs/45049176040), [Windows #45049176072](https://github.com/LMhdez/gaslux/actions/runs/45049176072). O Core offline não tem trigger `push dev`, pelo que não existe rerun desse workflow no SHA do merge; a composição foi verificada por blobs, não por teste end-to-end de WPF/automação no código combinado. Nenhuma emissão de release, assinatura de catálogo, escritor de disco ou hardware usado.

**Nível máximo nesta missão:** `CONTRACT / STATIC`. Windows 10 UEFI/GPT, `clean2`, identidade de disco VM, quota e restauro não admitidos; `E2E_BLOCKED_ENVIRONMENT`. Não se pode inferir `INSTALLED_GUEST`, `SHARED_DISK_DUAL_BOOT` nem `RECOVERY`. O texto histórico subsequente ("não integrado", "pendente de Safety") retrata os HEADs antigos descritos na sua própria data; **não é o estado atual após este merge**. As alterações documentais posteriores ao commit de merge não modificam o SHA já aprovado pela Safety.



[PR #361](https://github.com/LMhdez/gaslux/pull/361), branch `core/mint-wpf-vm-recovery-20261122`, introduz exclusivamente o workflow de contrato [core-source-provenance-offline.yml](../.github/workflows/core-source-provenance-offline.yml) nessa branch (não integrado em `dev`). Dois jobs: runner Ubuntu para origem Git e testes Python; runner `windows-2022` para build WPF, .NET e Pester. Classificação **CONTRACT / STATIC** — runner Windows não é um Windows 10 convidado instalado. Não executa QEMU-system, Proxmox, instalação Mint, GPT/ESP/BCD/WinRE, desinstalação ou recuperação.

- **RED real de contrato:** [Actions #45041672878](https://github.com/LMhdez/gaslux/actions/runs/45041672878), commit `9244960c58f7f9262bbb0b2645c1db998c992fd4`: 7/7 casos adversariais falharam conforme esperado, ao aceitarem origens upstream/falsas, endpoint publicado errado, ou tentarem SSH sem identificar previamente o checkout local.
- **GREEN parcial de proveniência:** [Actions #45041964939](https://github.com/LMhdez/gaslux/actions/runs/45041964939), commit `988d09ef0336debb06b0a1e7a6ff3a6fd5667e09`: 7/7 testes, Ruff e compileall aprovados. Não valida repositório remoto independente nem bytes do worktree por atestação externa.
- **Validação herdada separada:** [Actions #45042241970](https://github.com/LMhdez/gaslux/actions/runs/45042241970), commit `c74a84518fe3398f2397a1c3d2f9c9aa981a4200`: 242/242 testes `test_core.py` e `test_published_release.py` aprovados; `deployment_audit` reportou **FAIL**, `undeclared-entry` em `Scripts/libertix-cachyos-windows-evidence.ps1`, presente no baseline de `dev` e não modificado pela PR.
- **Windows build:** [Actions #45042303433](https://github.com/LMhdez/gaslux/actions/runs/45042303433), commit `28d4bb5cc3190ac045d9a29b25d4d370226f592c`: MSBuild `Libertix.sln` e teste C# pelo VS VSTest concluídos; Pester `pwsh` teve **790 PASS / 7 FAIL** por APIs incompatíveis no runner. [Reexecução #45042543201](https://github.com/LMhdez/gaslux/actions/runs/45042543201), commit `c2ddb1aac24b017eb21a9c4806442177e5c86621`: Pester mudou para Windows PowerShell 5.1; verificar conclusão no HEAD antes de validar.


- **Correção source-only do auditor (22-11-2026, nova intervenção):** [RED #45042802666](https://github.com/LMhdez/gaslux/actions/runs/45042802666), HEAD `bb02a7eece00fadde9c6d1b0d3a93a0d7de2a9de`: `undeclared-entry` para `Scripts/libertix-cachyos-windows-evidence.ps1`, apesar de ser um auxiliar manual e read-only da VM CachyOS, não distribuído pelo instalador. Aquele run teve **WPF MSBuild, VS VSTest/C# e Pester PASS**, mas `deployment_audit` FAIL; a conclusão global foi FAIL.
- **Correcção isolada:** `auto_tests/tools/deployment_audit.py` classifica **apenas** esse auxiliar como `SOURCE_ONLY_LAB_TOOLS`. Continua a validar `Scripts/modules/Gaslux.CachyosWindowsEvidence.psm1`, o `Join-Path $PSScriptRoot` resolúvel, o import requerido e a não inclusão nos layouts da aplicação; scripts de produção não declarados continuam a gerar `undeclared-entry`. Cinco regressões adversariais foram adicionadas a `auto_tests/tests/test_deployment_audit.py`, sem incluir quaisquer ficheiros de laboratório no `Libertix.csproj`.
- **GREEN estático (observado em 22-11-2026 UTC):** [Actions #45044259938](https://github.com/LMhdez/gaslux/actions/runs/45044259938), commit de código `4f699e4a83c6d17d730576c71dbd9db1f40ca48f`: job `source-identity-offline` **SUCCESS**, auditor **RESULT OK: 0**, **18/18** testes do auditor, **7/7** proveniência Gaslux e **242/242** Python herdado, Ruff e compileall aprovados. Na observação inicial, `windows-wpf-build` desse run permanecia em Pester; verificar resultado final e repetir CI no HEAD documental antes de integrar. Nível **CONTRACT/STATIC** exclusivamente, sem arranque guest, disco QEMU ou recuperação Windows.

**Safety F-361-01/F-361-02 — remediação de contrato, 22-11-2026 UTC:** [revisão Safety inicial](https://github.com/LMhdez/gaslux/pull/361#issuecomment-7082353359), [decisão Supervisor](https://github.com/LMhdez/gaslux/pull/361#issuecomment-7082376520), HEAD avaliado `b85df554e4b1a410f326f31303e4c59f00b85e2e`.

- **RED adversarial real:** [Actions #45046490577](https://github.com/LMhdez/gaslux/actions/runs/45046490577), commit `33cc39d3f81d33578e5baff99f3b27751cb3ed6c` (testes e instrumentação do workflow, implementação vulnerável ainda inalterada). F-361-01: **4/4 FAIL** em `published/local` com e sem `prepared_release`; o mock de `_restore_clean_snapshots` foi alcançado indevidamente antes da recusa. F-361-02: **4/5 FAIL**, com o caso original de remoção completa 1 PASS; variantes comentadas, strings e here-strings não geraram `source-only-module-not-imported`. Execução exclusivamente offline, sem Proxmox ou SSH reais. Os steps RED temporários foram retirados após reprodução.
- **Correção limitada:** `ValidationService.verify_source_provenance` reutiliza a mesma política de `prepare_server`, agora chamada por `AutomationService.run` antes de snapshots, preparação de dispositivos/Windows e rede, inclusive com `prepared_release`; validação redundante em `prepare_server` preservada. `deployment_audit.py` reconhece import executável por máscara lexical de comentários, strings e here-strings; construções incompletas levantam `AuditStructureError`. Contratos `SOURCE_ONLY_LAB_TOOLS`, módulos e entradas operacionais preservados. Nenhum writer de instalação alterado.
- **GREEN estático do código:** [Actions #45046862717](https://github.com/LMhdez/gaslux/actions/runs/45046862717), commit `744371b0438f1e650186eceafcfbe1d80af760b7`: job `source-identity-offline` **SUCCESS**, proveniência/automação **13/13**, auditor **23/23**, auditor completo `RESULT OK: 0 error(s)`, Python herdado **242/242**, Ruff e compileall **PASS**. O job WPF permanecia em curso no registo inicial; confirmar o estado na CI do HEAD documental final.
- **Sem operações remotas:** os casos inválidos instrumentam `_restore_clean_snapshots`, Proxmox, SSH, preparação Windows e boot secundário com mocks cuja contagem final em GREEN é zero. Não houve guest boot, instalação, rollback real, ou recuperação Windows. Git origin e HEAD são declarações controladas pelo operador, sem atestação de história remota nem dos bytes não commitados/symlinked. Findings marcados **REMEDIATED_PENDING_INDEPENDENT_REVIEW**, não fechados por Safety nem autorização de merge.

**Safety diferencial F-361-02 — terminadores de here-string Windows PowerShell 5.1 (22-11-2026 UTC):** [Safety #7082697059](https://github.com/LMhdez/gaslux/pull/361#issuecomment-7082697059) e [Supervisor #7082713603](https://github.com/LMhdez/gaslux/pull/361#issuecomment-7082713603) reabriram apenas F-361-02 no HEAD `89d42150e4bb5b9d6077f0782ed96fce27dd29c1`. **F-361-01 permanece CLOSED** e os seus ficheiros/contratos não foram alterados nesta intervenção.

- **Defeito:** `powershell_executable_code()` aceitava whitespace antes/depois do terminador (`^[ \t]*'@[ \t]*` ou `^[ \t]*"@[ \t]*`). Windows PowerShell 5.1 exige marcador de fecho na coluna zero. Um trecho contendo `$text = @'`, a linha `  '@` e de seguida `Import-Module -Name $module -Force -ErrorAction Stop` era aceite falsamente como import executável apesar de a here-string estar mal terminada. Fonte de sintaxe: [PowerShell Team, Microsoft](https://devblogs.microsoft.com/powershell/diagnosing-here-strings-with-powershell_ise/); não foi executado PowerShell sobre o reproducer.
- **RED provado em CI:** [Actions #45048821161](https://github.com/LMhdez/gaslux/actions/runs/45048821161), commit de testes `f461c6c7fe560cafd989012618e20e29937b4421` (analisador ainda vulnerável). Comando `.core-venv/bin/python -m pytest -q auto_tests/tests/test_deployment_audit.py` reportou **4 FAIL / 31 PASS**: LF/CRLF × aspas simples/duplas, todos com `Failed: DID NOT RAISE AuditStructureError`. A referência `Join-Path` ao módulo foi preservada na substituição em memória. Zero execução de PowerShell, Proxmox ou guest.
- **Correção mínima:** [commit `3c91147a1e53e27f8a2b22fd9894fbdaa2b2d989`](https://github.com/LMhdez/gaslux/commit/3c91147a1e53e27f8a2b22fd9894fbdaa2b2d989) altera somente a expressão de terminador no analisador canónico para `rf"(?m)^{re.escape(quote + '@')}\r?$"`, recusando indentação e caracteres adicionais, preservando CRLF. Não cria parser, workflow, branch, PR, dependência ou writer novo.
- **GREEN Python no código corrigido:** [Actions #45049002404](https://github.com/LMhdez/gaslux/actions/runs/45049002404), job `source-identity-offline` **SUCCESS** em `3c91147a1e53e27f8a2b22fd9894fbdaa2b2d989`: **35/35** testes do auditor (inclui 23 históricos e 12 novos), **13/13** testes de proveniência/automação, **242/242** herdados, auditor completo `RESULT OK: 0 error(s)`, Ruff, format e compileall aprovados. O job Windows/WPF estava a executar no momento deste registo; verificar a conclusão em CI no HEAD final documental antes de pedir Safety.
- **Limites:** máscara lexical estática, não cobertura integral da gramática PowerShell nem interpretação do script PowerShell 5.1 real; verificação de contratos **STATIC/CONTRACT**. Sem `INSTALLED_GUEST`, `SHARED_DISK_DUAL_BOOT`, rollback ou `RECOVERY` demonstrados; nenhuma operação sobre discos físicos, ESP, BCD, WinRE ou NVRAM. F-361-02 **REMEDIATED_PENDING_INDEPENDENT_SAFETY**, PR #361 mantém bloqueio de merge até avaliação diferencial independente.

**Limite operacional:** `BLOCKED_ENVIRONMENT` — não foi disponibilizada VM Windows 10 UEFI/GPT exclusiva, snapshot `clean2`, disco descartável isolado e recuperação demonstrada. Não existe prova de `INSTALLED_GUEST`, `SHARED_DISK_DUAL_BOOT` ou `RECOVERY`; nenhuma mutação de disco físico. A PR permanece Draft e não promove backends.

## 1. O que os resultados significam

| Categoria | O que a CI precisa demonstrar | O que NÃO demonstra |
| --- | --- | --- |
| CONTRACT / STATIC | pytest, Pester, .NET, Ruff, ShellCheck, schemas, fontes e fixtures, com logs no HEAD | Boot ou Windows real |
| SYNTHETIC_DISK | qemu-img/qemu-io, GPT/NTFS/ESP sintética, hashes/checkpoints de ficheiros privados | QEMU-system ou sistema operativo iniciado |
| QEMU_PROTOCOL | Processo QEMU/HMP/QMP ou socket local e troca de mensagens com endpoint controlado | Boot do sistema operacional |
| LIVE_GUEST | Processo QEMU-system com ISO verificada, kernel e userspace observados, serial ou outro witness ligado à VM | Root instalado nem primeiro boot sem ISO |
| INSTALLED_GUEST | Install real no QCOW2 e segundo QEMU sem mídia live, kernel/root/bootloader instalados observados | Windows coexistente |
| WINDOWS_GUEST | Setup/boot Windows genuíno em QCOW2 privado, build/proveniência e testemunhas de boot | Instalação Linux no mesmo disco |
| SHARED_DISK_DUAL_BOOT | Windows e Linux instalados no mesmo layout de VM, arrancados em sequência, GPT/ESP/BCD/WinRE e atualização verificadas | Recuperação pós-falha se não ensaiada |
| RECOVERY | Fault injection, restore ao baseline verificável, Boot Manager/WinRE/BCD/EFI, BitLocker e discos alheios preservados | Segurança em hardware físico |

**Não basta grep ao YAML:** considerar `if:`, triggers, dependências, consent variables, conclusões SKIPPED, red/green esperado, SHA da execução, logs, artefactos e witness host/guest. `qemu-img` não é `qemu-system`. `runs-on: windows-2022` não é uma VM Windows convidada dentro de QEMU.

## 2. Workflows identificados em dev (19)

A lista da pasta .github/workflows em dev à data inclui:

| Tipo | Workflows | Inspeção |
| --- | --- | --- |
| Live QEMU real (disponível em dev) | [Mint 22.3 live OVMF](../.github/workflows/mint-223-live-ovmf-boot.yml), [Zorin real ISO preflight](../.github/workflows/zorin-real-iso-preflight.yml), [Q4OS official ISO](../.github/workflows/gaslux-q4os-official-iso.yml) | Os YAML incluem QEMU-system/OVMF e etapas de guest live; não afirmam instalação completa. |
| Windows no runner (contratos, não Windows guest) | [windows-guest-recovery-evidence](../.github/workflows/windows-guest-recovery-evidence.yml), [cachyos-windows-recovery-evidence](../.github/workflows/cachyos-windows-recovery-evidence.yml), [multidistro-legacy-backend](../.github/workflows/multidistro-legacy-backend.yml) | Testes Pester/Python/.NET e fixtures; examinar o job exato. |
| Safety/GPT offline | [gpt-identity-gate](../.github/workflows/gpt-identity-gate.yml), [gpt-fd-crosscheck-compat-offline](../.github/workflows/gpt-fd-crosscheck-compat-offline.yml), [windows-ntfs-safety-regression](../.github/workflows/windows-ntfs-safety-regression.yml), [protected-authority-readiness-offline](../.github/workflows/protected-authority-readiness-offline.yml) | Não inferir QEMU operacional ou writes. |
| Observer offline | [observer-evidence-readonly-subset](../.github/workflows/observer-evidence-readonly-subset.yml), [observer-one-shot-ledger-offline-static](../.github/workflows/observer-one-shot-ledger-offline-static.yml), [observer-synthetic-boundary-offline](../.github/workflows/observer-synthetic-boundary-offline.yml) | Testam fronteiras de confiança sem controlo guest. |
| Distro metadata/qualidade | [gaslux-bazzite-atomic-origin](../.github/workflows/gaslux-bazzite-atomic-origin.yml), [gaslux-bazzite-iso-signature](../.github/workflows/gaslux-bazzite-iso-signature.yml), [gaslux-lab-media-probe](../.github/workflows/gaslux-lab-media-probe.yml), [distro-dossiers-static](../.github/workflows/distro-dossiers-static.yml), [distro-ui-schema-offline](../.github/workflows/distro-ui-schema-offline.yml), [bootstrap-libertix](../.github/workflows/bootstrap-libertix.yml) | Fonte/ISO/CI documental; não pressupor arranque guest. |

A presença de um workflow em dev não garante sucesso no commit mais recente. Ver a [página Actions](https://github.com/LMhdez/gaslux/actions).

## 3. Workflows e laboratórios históricos noutras branches

Estas referências são **pistas para reutilização**. Podem existir apenas em commits/branches históricos, ou ter sido encerradas e substituídas. Alguns YAML foram inspecionados diretamente na branch PR; outros têm apenas a descrição da PR como evidência. **Não os copiar para dev em bloco.**

| Família | Origem | Workflows / experiência observada no código ou PR | Nível máximo a reconfirmar por logs |
| --- | --- | --- | --- |
| CachyOS instalação isolada | [#36](https://github.com/LMhdez/gaslux/pull/36), [#42](https://github.com/LMhdez/gaslux/pull/42) | cachyos-official-iso, cachyos-backend-tests; Archiso, pacstrap, segundo boot sem ISO, updates/GRUB, overlays e SIGKILL | INSTALLED_GUEST, depois atualização isolada — sem Windows |
| CachyOS + Windows | [#180](https://github.com/LMhdez/gaslux/pull/180), [#192](https://github.com/LMhdez/gaslux/pull/192), [#205](https://github.com/LMhdez/gaslux/pull/205), [#248](https://github.com/LMhdez/gaslux/pull/248), [#263](https://github.com/LMhdez/gaslux/pull/263), [#279](https://github.com/LMhdez/gaslux/pull/279) | windows-x64-two-stage-firstboot, cachyos-windows10-real-archiso-readonly, cachyos-win10-shared-archiso-prewrite-e2e, cachyos-windows10-shared-root-pacstrap | WINDOWS_GUEST / read-only Archiso / target COW; mesmo disco dual boot e rollback por verificar por run |
| Windows/QEMU | [#217](https://github.com/LMhdez/gaslux/pull/217) | windows-x64-ovmf-usb-input-smoke; windows-hmp-prompt-ack-regression | HMP em QEMU pode correr **sem guest Windows** |
| Mint | [#204](https://github.com/LMhdez/gaslux/pull/204), [#233](https://github.com/LMhdez/gaslux/pull/233), [#271](https://github.com/LMhdez/gaslux/pull/271), [#274](https://github.com/LMhdez/gaslux/pull/274), [#276](https://github.com/LMhdez/gaslux/pull/276), [#278](https://github.com/LMhdez/gaslux/pull/278) | mint-cow-proof-contracts, mint-ab-forensic-checkpoint, mint-ab-cross-arm-integrity, mint-ab-f03-evidence; Windows+Mint e forense A/B | Distinguir guest real, qemu-img e mocks; relatar ESP/Recovery não atribuídas |
| Zorin | [#264](https://github.com/LMhdez/gaslux/pull/264), [#277](https://github.com/LMhdez/gaslux/pull/277) | zorin-windows10-cow-firstboot, zorin-synthetic-writeset | Live/instalação experimental e write-set sintético não são equivalentes |
| Pop!_OS | [#232](https://github.com/LMhdez/gaslux/pull/232), [#291](https://github.com/LMhdez/gaslux/pull/291), [#298](https://github.com/LMhdez/gaslux/pull/298), [#324](https://github.com/LMhdez/gaslux/pull/324) | windows10-popos-signed-live-same-cow (descrito na PR histórica); popos-six-gpt-preflight-only usa qemu-img/qemu-io mas explicitamente NO QEMU-system | LIVE_GUEST experimental vs SYNTHETIC_DISK — não combinar as provas |
| Q4OS Windows | [#231](https://github.com/LMhdez/gaslux/pull/231), [#299](https://github.com/LMhdez/gaslux/pull/299), [#318](https://github.com/LMhdez/gaslux/pull/318) | gaslux-q4os-windows10-qcow2 e gaslux-q4os-windows-boundary com QEMU/QMP; gaslux-q4os-qmp-offline **sem QEMU-system** | Windows/QMP sintético e offline devem ser classificados separadamente |
| Q4OS UI | [#258](https://github.com/LMhdez/gaslux/pull/258), [#270](https://github.com/LMhdez/gaslux/pull/270) | q4os-summary-repro-2vm, q4os-ui-repro-2vm: dois guests OVMF e screenshots reais da página Users/Summary; STOP antes de Install | LIVE_GUEST + UI observada; não instalação |
| Bazzite | [#250](https://github.com/LMhdez/gaslux/pull/250), [#262](https://github.com/LMhdez/gaslux/pull/262), [#280](https://github.com/LMhdez/gaslux/pull/280), [#320](https://github.com/LMhdez/gaslux/pull/320) | gaslux-bazzite-official-iso-ovmf e bazzite-iso-public-readback; bazzite-iso45-evidence-replay **não executa guest**; Bazzite OCI/bootc readback é host-only | ISO/trust e UI/OCR experimental; não writer nem dual boot |
| Observer | [#259](https://github.com/LMhdez/gaslux/pull/259), [#267](https://github.com/LMhdez/gaslux/pull/267), [#269](https://github.com/LMhdez/gaslux/pull/269), [#273](https://github.com/LMhdez/gaslux/pull/273) | installer-observer-lab (2 QEMU isolados), installer-observer-gpt-readonly, safety-qemu-gpt-host-guest, safety-windows10-qemu-no-writer, observer-gpt-qemu-one-shot (gate restrito) | HOST/QEMU/GPT read-only, sem guest input autorizado |

**Evidências históricas explícitas:** [CachyOS primeiro boot #43954231860](https://github.com/LMhdez/gaslux/actions/runs/43954231860), [Mint live #44147047164](https://github.com/LMhdez/gaslux/actions/runs/44147047164), [Mint Windows forense #44731118098](https://github.com/LMhdez/gaslux/actions/runs/44731118098), [Zorin dois boots #44582546627](https://github.com/LMhdez/gaslux/actions/runs/44582546627). São referências de laboratório com resultado e âmbito descritos em PRs; abrir jobs e artifacts antes de extrapolar. Não declarar que todos têm conclusão SUCCESS.

### CachyOS #314 — execução offline, não VM (22-11-2026)

O workflow `cachyos-bcd-fat32-trace-offline.yml` na [PR #314](https://github.com/LMhdez/gaslux/pull/314) executou [Actions #45020744228](https://github.com/LMhdez/gaslux/actions/runs/45020744228), **SUCCESS, 85 testes offline**, no HEAD `a341bd059916a151fa49fb58435a69945e005d5a`. Classificação: **SYNTHETIC_DISK + CONTRACT**, não `QEMU_SYSTEM`, `INSTALLED_GUEST`, `WINDOWS_GUEST`, `DUAL_BOOT` ou `RECOVERY`. A fixture RAW é esparsa, 128 GiB lógicos, só ficheiro regular temporário; análise QEMU é apenas consistência de claims e parser de trace.

Após essa execução foram adicionados recusa explícita `O_PATH` e um teste adversarial até `f5efccd50507248ca447fa5883900d951289c551`. [Action #45021184614](https://github.com/LMhdez/gaslux/actions/runs/45021184614) confirmou **SUCCESS no HEAD exato**, com 16 FAT32/QEMU + 18 ESP/RAW + 23 ETW + 29 BCD A/B = **86/86 testes offline**, compileall e Ruff; continua **sem QEMU-system nem Windows guest**. Safety diferencial ainda pendente. Captura histórica ESP QCOW2, QMP FD→`blk`, processo escritor e rollback continuam por demonstrar.

## 4. Seleção correta de workflow por missão

1. Selecionar a capacidade em falta (ISO identity, guest live, installed boot, Windows boot, update, dual boot, rollback, trust).
2. Consultar o último código e a lista de workflows em dev e na branch original; verificar também PRs fechadas com commits ainda recuperáveis.
3. Ler as condições `if`, `on`, `workflow_dispatch`, `permissions`, consents `GASLUX_*_CONSENT`, recursos de runner, mídia externa, hashes, script chamado e uploader.
4. Confirmar se a ação exige imagem Windows licenciada, credenciais, KVM, OVMF, swtpm, disco mínimo, nested virt ou fonte upstream disponível. Se faltar, relatar indisponibilidade, não falsificar prova.
5. Só escrever em **QCOW2/RAW privado, regular-file, verificado e descartável**, com snapshot/restore e imagem backing imutável; nunca em host block devices. Autorização permanente limitada em [AI_POLICY](../AI_POLICY.md).
6. Guardar SHA do código, URL/ID Action e job, status/conclusion reais, comando QEMU, host/guest witness, imagens de disco identificadas e hashes antes/depois; não publicar ISO/Windows QCOW2 ou segredos como artefactos.
7. Atualizar o dossier do backend apenas com o novo nível efetivamente provado, mantendo as fases superiores como PENDENTE.

## 5. Anti-padrões encontrados na história

- Workflow com a palavra QEMU e `SKIPPED` a ser reportado como arranque Windows.
- qemu-img/qemu-io ou libguestfs a ser confundido com QEMU-system.
- Concluir sucesso por marcador guest sem validação host de processo, disco, firmware, shutdown e correspondência ao HEAD/transaction.
- COW descartável imutável ser confundido com recuperação de uma alteração no mesmo disco Windows.
- QMP, peer Unix ou /proc PID/FD tratado como prova de guest autenticado.
- Comparar digests ESP/Recovery e afirmar causalidade sem braço Windows-only de controlo.
- Sobrescrever workflows antigos sem consultar a branch de origem e sem preservar o consent gate/segurança.
- Criar outro workflow porque o existente tem nome pouco evidente; preferir adaptar workflow já testado após rever as dependências.


## Observer HOST/FD — integração e reconciliação em dev (22/11/2026)

- [#319](https://github.com/LMhdez/gaslux/pull/319) foi integrada em `dev` por `b57bbf97057a154beeb744bcbeef710687d520b4`: HOST/FD e Local Peer de sockets Unix são diagnóstico local **DENY-ONLY**, não autenticação do guest nem associação independente QEMU→disco.
- [#312](https://github.com/LMhdez/gaslux/pull/312) foi integrada por `e382cad6760ad71df03bebf463f435f682a07508`, preservando as 16 funções históricas de teste da [#294](https://github.com/LMhdez/gaslux/pull/294). A #294 foi encerrada sem merge; a workflow antiga e os seus commits continuam recuperáveis em `e7941ef3eb26c0cae1a2d7fbe1b3009eb050c5c9`, mas não executam em `dev`.
- No HEAD de `dev` `e382cad6760ad71df03bebf463f435f682a07508`, as Actions **SUCCESS** incluem: [HOST/FD #45021654845](https://github.com/LMhdez/gaslux/actions/runs/45021654845), [Windows Recovery #45021654768](https://github.com/LMhdez/gaslux/actions/runs/45021654768), [CachyOS recovery #45021654819](https://github.com/LMhdez/gaslux/actions/runs/45021654819) e [GPT FD #45021654757](https://github.com/LMhdez/gaslux/actions/runs/45021654757). São **testes de contratos/offline**: não demonstram arranque QEMU no percurso Observer, guest autenticado, instalação, dual boot ou rollback Windows.
- **Atualização confirmada a 22/11/2026:** a [#325](https://github.com/LMhdez/gaslux/pull/325) foi **integrada em dev** no commit `8e68a475d6397ba8fef2e0f9f83758545e202a5f`, com [CI QEMU #45022336906](https://github.com/LMhdez/gaslux/actions/runs/45022336906) SUCCESS (QEMU com `-S`, imagens QCOW2/RAW descartáveis, host PID/pidfd/FD, QMP e GPT host; sem prova de guest autenticado, instalação ou rollback). A #294 continua fechada sem merge direto; preservar as provas históricas separadamente.


Para contratos base e critérios de estabilidade, ver [histórico/guia de agentes](AGENT_HISTORICAL_PLAYBOOK.md), [ARCHITECTURE](ARCHITECTURE.md), [issues CachyOS #3](https://github.com/LMhdez/gaslux/issues/3) e [Bazzite #254](https://github.com/LMhdez/gaslux/issues/254).

## 2026-11-22 — Windows 10 UEFI/GPT resource preflight (new bounded admission prerequisite)

This branch introduces [windows_vm_host_capacity.py](../auto_tests/tools/windows_vm_host_capacity.py) and [Windows 10 host capacity preflight](../.github/workflows/windows10-vm-host-capacity.yml). The tool reads actual `statvfs` free backing-space bytes on the disposable GitHub runner and compares them with a clearly labeled **historical Mint A/B initial requirement** of `867710795776` bytes. The previously measured runner had `91273920512` available bytes, giving a deficit of `776436875264` bytes, as recorded in PR #350. Those figures are *historical measurements*, not claims about the current runner; each CI run measures its own available bytes.

**Evidence scope:** `BLOCKED_STORAGE` or `CAPACITY_ONLY_OK`, both with `windows_lab_admitted=false`. The script does not create QCOW2, attach disks, boot Windows, touch NVRAM/BCD/ESP, assert media provenance, verify snapshot/restore or install Linux. A passing CI job proves only that the negative/positive capacity classification ran correctly; it cannot establish a Windows VM or satisfy the Mint install/dual-boot/recovery acceptance gate. Even `CAPACITY_ONLY_OK` requires a distinct owned virtual disk, authenticated Windows media, actual guest boot, snapshot and restore witnesses before any guest mutation.

This avoids expensive or unsafe VM startup on a runner already known to have insufficient real storage, without conflating sparse QCOW2 *virtual size* with physical host capacity. When real backing storage is sufficient, the next independent admission gates remain open. The tool is deliberately read-only, no model or GitHub write permissions, and cannot promote release eligibility. This is useful to the final project but **not an installer implementation**.

## 2026-11-22 — read-only destination cross-backend contract (PR #337)

- [PR #337](https://github.com/LMhdez/gaslux/pull/337) adds host-only
  `assess_authenticated_destination` with actual QEMU pidfd/procfd
  observations, held QCOW2/backing/checkpoint read-only FDs, checked SHA-256,
  canonical RAW backing GPT parser and *unchanged*, pinned #267 no-writer gate.
- [Actions #45032388422](https://github.com/LMhdez/gaslux/actions/runs/45032388422)
  and [#45032391998](https://github.com/LMhdez/gaslux/actions/runs/45032391998)
  **SUCCESS** on core HEAD `d2e382a60120d09a0b225e4188309f48f0315845`:
  private QEMU stopped before guest boot; 11 destination attack/positive
  cases, #327 BZD-DEST-01 suite and #267/HOST-FD/QEMU regressions;
  Ruff + compileall passed.
- [CachyOS recovery #45032392005](https://github.com/LMhdez/gaslux/actions/runs/45032392005)
  and [Windows recovery #45032392037](https://github.com/LMhdez/gaslux/actions/runs/45032392037)
  **SUCCESS** on the same HEAD. All are contract/fixture
  runs, **not** Windows/Linux boot, dual boot, in-place recovery or rollback.
- Properties: local FD and backing GPT **PROVEN locally**; caller plan, source
  and write-set ownership **CLAIMED**; independent backend/FD, effective
  QCOW2 guest GPT and checkpoint authenticity **UNPROVEN**;
  Guest channel, write and installation authority **DENIED**.
  No release or stability claim.

## 2026-11-22 — #337 integration branch reconciled with dev (non-destructive)

Original #337 HEAD `f1e082c37ab58887f942b1e9ab0a841cb4b2b02a` composed with dev `55a70a90bdde29d0d41d4592de205013ee61bc16` by a two-parent merge (common ancestor `8e68a475d6397ba8fef2e0f9f83758545e202a5f`). The only overlapping path was this evidence index: retain the entire dev text including #361/#368/#369 and append the original #337 historical section without editing it. The authenticated_destination.py source blob `328653beca42b5ac006974d014e1bc6da1182e63` remains unchanged; Safety D-337-01 technical closure applies exclusively to the audited offline read-only code. Fresh exact-composition CI and dev integration checks are mandatory. No writer, independent Guest or Windows recovery authorization.

## 2026-11-22 — AUTH-DEST-128G-READONLY-01, separate dependent branch

- [Actions #45034846402](https://github.com/LMhdez/gaslux/actions/runs/45034846402):
  **SUCCESS** on tested implementation SHA
  `6a94093271610dbd2ff908c2b8692e332e1585a1`. Real QEMU started
  **paused**, a test-owned RAW backing was created with **128 GiB apparent
  size but sparse allocation**, and a small QCOW2 overlay was observed
  read-only. No Windows image/guest/source authentication was provided.
- New bounds: QCOW2 apparent 64 MiB, RAW virtual 128 GiB, each image
  allocated maximum 32 MiB, total allocated 64 MiB, checkpoint 64 KiB,
  `qemu-img` JSON 64 KiB, inspection deadline 15 s default. Unknown
  quota, short read, I/O failure, mutation, FD swap, backing mismatch,
  checkpoint foreign transaction and user-space timeout all deny.
  `FULL_BACKING_HASH_NOT_COMPLETED` is the **correct outcome** of a
  structurally valid large-disk sample.
- Existing #337 64 MiB small disk positives continue full SHA-256;
  dependent branch addresses independent Safety D-337-01 short positive
  `pread` without altering parent #337. The index does **not**
  treat the 128 GiB sample/geometry as whole-file authentication.
  `guestChannelAuthenticated=false`,
  `productionStorageWritesAuthorized=false`,
  `rollbackProven=false`, `sameDiskDualBootVerified=false`,
  `stable=false`.
  See [resource and trust contract](AUTH_DEST_128G_READONLY.md).


## 2026-11-22 — SAFETY2-346-01: inherited-pipe subprocess RED and scoped candidate fix

- Historical **RED**: [PR #355](https://github.com/LMhdez/gaslux/pull/355),
  Safety HEAD `b690cf3b7da0ec34b950e354a4b8af8bd94a70c0`,
  [Actions #45037813419](https://github.com/LMhdez/gaslux/actions/runs/45037813419),
  SUCCESS **only as an expected-negative runner**. Source tested:
  #346 `9306d0fff8cc89794b83fe002ae133c110e641ae`.
- Producer process cleanup correction in existing
  [PR #346](https://github.com/LMhdez/gaslux/pull/346),
  code `4ab0f13b718fabf4d8cb5598626ae3df67eafce1`,
  regression code `431599b0b5e6f04f9b7617c028bfb1091771cef7`,
  strict lint adjustment `00f93376210c3bce8ab01e3ceb237a70cb0a78b8`.
  POSIX session isolation, group kill before leader reap, time-limited group
  disappearance and cleanup-denial are scoped to `_bounded_info`.
- Exact-source independent GREEN and Safety-2 judgement **pending**.
  The original Safety test shim discards `start_new_session`; only its
  forwarding adapter and checkout reference should be corrected by Safety-2,
  not its adversarial assertion. No new runtime writer/guest authority.
- Evidence type: **QEMU_HOST / offline subprocess**, not GUEST_BOOT,
  INSTALLED, DUAL_BOOT, RECOVERED or CERTIFIED. No Windows/ESP/BCD/WinRE
  change. Preserve `FULL_BACKING_HASH_NOT_COMPLETED` and
  `DENY_NO_WRITER`.


### 2026-11-22 — #346 producer CI after process-group correction

- #346 tested HEAD `6c2af28acd7da24ce127de0909c66e15147ff873`,
  [push #45054177113](https://github.com/LMhdez/gaslux/actions/runs/45054177113)
  **SUCCESS**, [PR #45054181689](https://github.com/LMhdez/gaslux/actions/runs/45054181689)
  **SUCCESS**. Strict Ruff/format/compile, synthetic sparse-128GiB real
  **paused** QEMU, real subprocess descendant cleanup and foreign-session
  isolation, inherited #337/#327/#267, and protected checkout verification.
- No independent #355 oracle GREEN on corrected head yet. Exact Safety-2
  request at [#7083477427](https://github.com/LMhdez/gaslux/pull/355#issuecomment-7083477427).
  Evidence stays **QEMU_HOST / offline, DENY_NO_WRITER**; source/guest
  authentication and full 128GiB RAW hash remain unproven.

## 2026-11-22 — #346 reconciled after #337 dev integration

Corrected #346 source at `49389810a46d43bee407304a237b912b2faebc07` was composed after #337 landed in dev at `c97cef409c39f6d488d9ec0722b3cfa845685826`. The paragraphs above are retained as dated snapshots; the later [Safety-2 RED→GREEN decision](https://github.com/LMhdez/gaslux/pull/355#issuecomment-7083769456) closed `SAFETY2-346-01` only in the offline HOST read-only boundary. The newly composed HEAD requires fresh CI. No change to `FULL_BACKING_HASH_NOT_COMPLETED`, `DENY_NO_WRITER`, guest trust or Windows rollback/writer authority.

## 2026-11-22 — 128GiB #342+#346 canonical deny-only reconciliation

- [PR #356](https://github.com/LMhdez/gaslux/pull/356),
  code HEAD `72106b2dfe4d38612ea37cdc8b0618a33298fa9e`,
  [CI push #45037589606](https://github.com/LMhdez/gaslux/actions/runs/45037589606)
  and [CI PR #45037640437](https://github.com/LMhdez/gaslux/actions/runs/45037640437)
  **SUCCESS on exact code SHA**.
- The historical #342 metadata-probe test suite ran from its own
  immutable source checkout, alongside #346's actual paused-QEMU,
  sparse 128GiB pinned-FD/GPT/checkpoint contracts and newly
  imported-only-by-behavior 32-byte QCOW2 header, checkpoint-space estimate,
  and final allocated-block verification. No duplicate runtime API.
- Independent upstream #337 D-337-01 digest regressions, #327 BZD,
  #267 no-writer and HOST/FD tests passed. Entire 128 GiB RAW was
  **not** hashed, original Windows checkpoint was not authenticated,
  and QEMU internal backend or guest provenance remain unproven.
  `DENY_NO_WRITER` stays invariant. Documentation-only changes
  after this tested code SHA require separate exact-head checks.

## 2026-11-22 — #356 non-destructive reconciliation after #346 Safety-2 closure

The historical PR #356 head `83489eee123c124266b0c514b8f20e6e19ca9bc2` and corrected PR #346 `49389810a46d43bee407304a237b912b2faebc07` share ancestor `9306d0fff8cc89794b83fe002ae133c110e641ae`. This composition preserves both histories using a two-parent merge; the final `_bounded_info` function matches approved #346 byte-for-byte, while 32-byte QCOW2 header/version/geometry, `statvfs` checkpoint estimate and final `st_blocks` recheck from #356 are preserved. The independent [Safety-2 oracle #355](https://github.com/LMhdez/gaslux/pull/355#issuecomment-7083769456) was GREEN on **#346's corrected SHA only**, not yet independently reviewed on the combined candidate; its immutable original test blob `c29c68a13967377c4a3ee89c13087b2ce6bad6b5` is reused in the existing #356 CI workflow. Before any decision, confirm CI on the new exact merged HEAD.

**Evidence classification:** QEMU stopped / host-only read-only synthetic files and contracts, NEVER installed Guest, Windows recovery, full 128GiB RAW hash, or writer. Continue to refuse `FULL_BACKING_HASH_NOT_COMPLETED`, `DENY_NO_WRITER`, `productionStorageWritesAuthorized=false`, `checkpointReserveProven=false`, `checkpointRestorationProven=false`. No release or dev merge.

## 2026-11-22 — PR #356 corrected parent composition / independent Safety oracle

**Committed histories:** first parent #356 `83489eee123c124266b0c514b8f20e6e19ca9bc2`, second parent corrected #346 `49389810a46d43bee407304a237b912b2faebc07`; merged at `22d8da1df232e0216a882242d349562bbecdcd7d`. Workflow ancestry check fixed at **code HEAD `a6e2f01ee061f05917eb1930dadbc1dfb099905d`** using full checkout depth (the earlier initial merged HEAD run [#45057399777](https://github.com/LMhdez/gaslux/actions/runs/45057399777) failed during preflight because shallow history could not prove both parents, not a QEMU regression). The final code HEAD had **3/3 SUCCESS**: [push QEMU #45057466420](https://github.com/LMhdez/gaslux/actions/runs/45057466420), [PR QEMU #45057470701](https://github.com/LMhdez/gaslux/actions/runs/45057470701), [docs #45057470700](https://github.com/LMhdez/gaslux/actions/runs/45057470700). Both QEMU runs include actual stopped-QEMU HOST FD/GPT, #337, #346/#356, original 12-case #342 suite, inherited #327/#267 and 15 original independent #355 oracle cases using externally pinned checkout and verified composed import blob `a1a6364b12cf9a6b988eb124e2aa66e374c32cfe`. Startup/cleanup failure injection rejects safely.

**Evidence classification:** QEMU_PROTOCOL + SYNTHETIC_DISK + CONTRACT only; NO LIVE_GUEST, INSTALLED_GUEST, WINDOWS_GUEST, SHARED_DISK_DUAL_BOOT or RECOVERY. A sparse 128GiB virtual extent is not an authenticated whole-RAW hash. Maintain `FULL_BACKING_HASH_NOT_COMPLETED`, `DENY_NO_WRITER`, `checkpointReserveProven=false`, `checkpointRestorationProven=false`, `productionStorageWritesAuthorized=false`. Independent differential Safety-2 assessment of combined HEAD is **pending**. No merge.

## 2026-11-22 — #356 propagated across merged #337/#346 dev chain

After [PR #337](https://github.com/LMhdez/gaslux/pull/337) and [PR #346](https://github.com/LMhdez/gaslux/pull/346) reached `dev`, the original #356 source approved by [Safety-2](https://github.com/LMhdez/gaslux/pull/356#issuecomment-7084162704) remains at verified module blob `a1a6364b12cf9a6b988eb124e2aa66e374c32cfe`. This entry preserves all current dev historical sections including #361/#368/#369 and the #346 subprocess Safety closure. The new #356 HEAD requires its own exact-head QEMU/GPT/QCOW2 and immutable 15-case #355 oracle, plus post-merge checks; approval of the old SHA alone is not sufficient proof of environment compatibility. Evidence remains HOST read-only; no authenticated RAW 128GiB digest, installed Guest, Windows recovery, physical disk or writer authority. `DENY_NO_WRITER`, `checkpointReserveProven=false`, `checkpointRestorationProven=false`, and `productionStorageWritesAuthorized=false` remain enforced.


## MINT-393 — Feature Factory Qwen e integração diagnóstica em dev (24-11-2026 UTC)

- Feature Factory real [#45354202973](https://github.com/LMhdez/gaslux/actions/runs/45354202973) **SUCCESS** no `main@c8184573226481103ae4992ce17d369dfb92ba6e`: Qwen 3.5 9B real, proposta AST/funcional, testes de contrato/backend, job independente Safety e publicação da [PR Draft #393](https://github.com/LMhdez/gaslux/pull/393). Não é evidência de guest Linux/Windows.
- A PR #393 corrigiu só formatação no HEAD `935527ac696a086e8c7d1eaac3fcfec484a3ab2c`, preservando a AST. **CI do HEAD:** [multidistro #45358863330](https://github.com/LMhdez/gaslux/actions/runs/45358863330), [CachyOS recovery #45358863160](https://github.com/LMhdez/gaslux/actions/runs/45358863160), [Windows recovery #45358863174](https://github.com/LMhdez/gaslux/actions/runs/45358863174): 3/3 SUCCESS. [Safety independente técnica](https://github.com/LMhdez/gaslux/pull/393#issuecomment-7126656760): `SAFETY_APPROVED_NON_WRITER`, 11/11 casos isolados e equivalência AST. [Avaliação técnica Mint](https://github.com/LMhdez/gaslux/pull/393#issuecomment-7126717329): `BACKEND_APPROVED_NONWRITER`, sem aprovação humana formal.
- [Merge #393](https://github.com/LMhdez/gaslux/commit/e61e42457bbabb2cc9d62269f3a892692e166307) em `dev`, commit `e61e42457bbabb2cc9d62269f3a892692e166307`; **somente** um auxiliar read-only com oito gates faltantes e duas flags `False`. O `push dev` acionou os runs [#45360305701](https://github.com/LMhdez/gaslux/actions/runs/45360305701), [#45360305212](https://github.com/LMhdez/gaslux/actions/runs/45360305212), [#45360305164](https://github.com/LMhdez/gaslux/actions/runs/45360305164), [#45360305091](https://github.com/LMhdez/gaslux/actions/runs/45360305091), [#45360305083](https://github.com/LMhdez/gaslux/actions/runs/45360305083), [#45360305046](https://github.com/LMhdez/gaslux/actions/runs/45360305046), [#45360304961](https://github.com/LMhdez/gaslux/actions/runs/45360304961). **Verificar conclusão individual antes de declarar CI pós-merge totalmente verde.**
- **Nível da prova:** STATIC/CONTRACT. Nenhum Windows instalado em VM, instalação Mint, dual boot, upgrade, uninstall ou rollback foi demonstrado por esta PR; sem autoridade para modificar discos físicos ou stable. A aceitação Windows/Linux em VM continua obrigatória para funcionalidades de instalação, mas não para este auxiliar estritamente não operacional.

## Evidência de integração 22-11-2026 — Observer e Zorin

- Observer [#325](https://github.com/LMhdez/gaslux/pull/325), merge `8e68a475d6397ba8fef2e0f9f83758545e202a5f`: [Actions pós-merge 45029499886](https://github.com/LMhdez/gaslux/actions/runs/45029499886), [45029499910](https://github.com/LMhdez/gaslux/actions/runs/45029499910) e restantes verificações de Safety/contratos concluíram com sucesso no merge. O teste QEMU com `-S` no HEAD candidato `ea36c73215974827fbe5d8e3621217790ab2700f` foi [45022341631](https://github.com/LMhdez/gaslux/actions/runs/45022341631), com observação do processo e FD read-only, **sem prova de** guest boot/autenticidade, instalação, dual boot ou rollback.
- Zorin [#281](https://github.com/LMhdez/gaslux/pull/281) HEAD `79264bd147f5d3e71de59b0f126e5906cfafa52e`, [Actions #45021477864](https://github.com/LMhdez/gaslux/actions/runs/45021477864): `synthetic-race-replay` e `clean-dev-zorin-subset` aprovados. O segundo copiou oito ficheiros de diagnóstico e executou suites contra a API Safety #307 no `dev` `8e68a475d6397ba8fef2e0f9f83758545e202a5f`, sem QEMU. Este resultado **não** certifica a nova branch `integration/zorin-277-281-fd-nowriter-dev-20261122` até à sua própria CI; requer revisão Safety para integrar, não promove Zorin a novo nível E2E.

**Nota de HEAD (22-11-2026 13:55 UTC):** a branch #281 avançou para `a26c0cda741323f0d4457aa662daa85279e726e5` após a execução `45021477864` no commit `79264bd147f5d3e71de59b0f126e5906cfafa52e`. Os quatro ficheiros operacionais (verificador, dois testes e schema) mantiveram exatamente os mesmos Git blob SHAs nesta mudança; a documentação evoluiu. A CI `45021477864` não deve ser atribuída a `a26c0cda` sem check próprio.

## Revalidação CI de integração, 2026-11-22 UTC

- O [HEAD actualizado #281](https://github.com/LMhdez/gaslux/pull/281/commits/a26c0cda741323f0d4457aa662daa85279e726e5) `a26c0cda741323f0d4457aa662daa85279e726e5` tem dois checks **SUCCESS** em [Actions #45029971598](https://github.com/LMhdez/gaslux/actions/runs/45029971598). Os quatro blobs operacionais copiados para a reconciliação permanecem idênticos aos do HEAD anterior `79264bd`.
- Criada [PR #328](https://github.com/LMhdez/gaslux/pull/328) em **draft**, baseada directamente em `dev` `8e68a475d6397ba8fef2e0f9f83758545e202a5f`, sem incorporar a ancestralidade #264. A CI da primeira versão `ee3743f9332361ec1cf584d276f3b6777c26b4b2` terminou **SUCCESS** em [Actions #45030158071](https://github.com/LMhdez/gaslux/actions/runs/45030158071). Incluiu regressões sintéticas Zorin e GPT/FD, compileall, Ruff e JSON Schema. **Este resultado inicial não valida automaticamente commits posteriores na PR.**
- Mantém-se bloqueado o merge até revisão Safety independente da nova composição e checks verdes no HEAD final. Nenhuma destas Actions prova instalação, arranque Windows/Linux, actualização, rollback ou autorização de escrita.

### Observer — experiência QEMU HOST virtio-serial Guest Peer, **proveniência guest não comprovada** (22/11/2026)

Uma experiência adicional baseada em `dev` `8e68a475d6397ba8fef2e0f9f83758545e202a5f` combina o QEMU de #325, iniciado com `-S`, com um chardev Unix associado a hardware virtio-serial, reutilizando `LocalTransportWitness` de #319. O kernel identifica o **servidor HOST QEMU**, mas a execução guest e a contagem de mensagens não são medidas e **nenhum byte é autenticado como observação Guest**. Testes negativos: socket ausente, proxy local falso, processo QEMU divergente, transporte interrompido, claims forjadas e replay. Os metadados locais podem ser exportados para JSON + SHA-256 não assinado, explicitamente `NOT_INDEPENDENT` e `BLOCKED_TRUST_ROOT`. Não confundir uma conexão host↔QEMU com canal host↔guest autenticado.

**Registo histórico:** [Action #45030470016](https://github.com/LMhdez/gaslux/actions/runs/45030470016), **SUCCESS**, HEAD `131f330691b299679a46461616b5e7fa115de882`: **28 testes QEMU / Guest Peer reais + 57 regressões Observer = 85 PASS**, Ruff/format/compileall e SHA #267/#286. O [artefacto #14757198793](https://github.com/LMhdez/gaslux/actions/runs/45030470016/artifacts/14757198793) contém manifesto local JSON e SHA-256, **não assinado nem independentemente autenticado**. QEMU PID 3293 foi observado como peer HOST do socket `virtio-serial`. Os campos originais `guestBooted=false` e `guestObservationsReceived=0` eram constantes do host, não medições. O novo candidato distingue essas declarações de medições e mantém `BLOCKED_TRUST_ROOT`; nenhuma destas execuções valida o novo candidato ou prova guest autenticado, dual boot ou recuperação Windows.

O commit posterior de origem #331 `412cca6e28d5268b10b30c3da3fd8b6e24d31a84` documentou este run histórico e acrescentou os gatilhos da workflow para este índice; o run não foi executado nesse commit. A API do artefacto retornou 404 em 24-12-2026; disponibilidade e conteúdo atuais não foram verificados. O rótulo histórico `QEMU_SYSTEM_STOPPED_HOST_ONLY` não é uma medição do estado de execução guest.

**Candidato local, 24-12-2026:** a composição preparada usa `dev` `40436377e11b5f5f6cc436e774319204e26bf88f`. O [run Zorin histórico #45030297731](https://github.com/LMhdez/gaslux/actions/runs/45030297731) passou no HEAD #328 `f801d762a285b6a7b65d8f460cb857c1216909cf`; nem esse run nem os 85 testes Observer históricos validam a composição local atual.

**PR #624, 24-12-2026 UTC:** no HEAD `8abc6456f8e4433a17e87fb9f44955b1a1ecddc7`, o [Observer QEMU](https://github.com/LMhdez/gaslux/actions/runs/51592672239/job/159461626002), [canonical](https://github.com/LMhdez/gaslux/actions/runs/51592672335/job/159461626927) e [shared destination](https://github.com/LMhdez/gaslux/actions/runs/51592672131/job/159461625598) passaram; o [offline](https://github.com/LMhdez/gaslux/actions/runs/51592672223/job/159461625866) terminou com 803 testes passados e 25 erros de setup por seleção sem o ambiente QEMU fixado. Uma correção local exclui as três suítes com ambiente fixado da seleção offline e executa-as no workflow QEMU reutilizado quando há alterações relevantes ou baseline desconhecida; o check offline recusa falhas e skips inesperados. A correção precisa de CI própria. O ruleset `dev` observado exige o check offline, mas não exige independentemente o check Observer QEMU.
