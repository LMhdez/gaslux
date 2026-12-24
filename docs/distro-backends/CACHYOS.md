# CachyOS — ONE-SHOT backend dossier

> **Atualização de navegação (22-11-2026):** este dossier mantém a análise histórica de 19-11. Revalidar HEADs, PRs/merges, media e artefactos antes de usar as propostas. Ver [histórico e instruções por agente](../AGENT_HISTORICAL_PLAYBOOK.md), [índice GitHub Actions/VM](../CI_VM_EVIDENCE_INDEX.md) e [contratos partilhados](SHARED_CONTRACTS.md). Propostas antigas de criação de branch/PR não substituem a regra atual de reutilização e consolidação; testes QEMU descartáveis têm autorização delimitada em [AGENTS](../../AGENTS.md).

**Revisão:** 2026-11-19. **Maturidade:** EXPERIMENTAL / PENDENTE: não autorizado para catálogo estável. Ver [contratos gerais](SHARED_CONTRACTS.md). **Não usar este documento como autorização de escrita.**

## 1. Resumo executivo e estado
Rootfs Live Archiso não é target instalado; CI de GPT/ext4/Windows não demonstra pacstrap ou Linux instalado. O objectivo é uma instalação nativa automatizada ao lado do Windows, com prova independente dos dois boots e recuperação. Compatibilidade upstream não equivale a suporte validado no Gaslux.

## 2. Fontes oficiais, versões e proveniência
- [Origem oficial/media](https://cachyos.org/download/) — versão/release: **nenhuma versão no catálogo estável**. [DOCUMENTADO como endereço de referência; revalidar disponibilidade, conteúdo e assinatura na data da execução.]
- [Documentação upstream](https://wiki.cachyos.org/installation/installation_on_root/) — instruções gerais, não aprovação de boot sem USB. [DOCUMENTADO; verificar versão, data e parâmetros antes de automatizar.]
- [Configuração Gaslux main](https://github.com/LMhdez/gaslux/blob/main/release-config.json) — não contém esta distribuição. [IMPLEMENTADO]
- [Arquitectura Gaslux](https://github.com/LMhdez/gaslux/blob/dev/docs/ARCHITECTURE.md), [issue de aceitação CachyOS #3](https://github.com/LMhdez/gaslux/issues/3) e [Windows 11 #71](https://github.com/LMhdez/gaslux/issues/71) e [PR multidistro #7](https://github.com/LMhdez/gaslux/pull/7). [IMPLEMENTADO/critério documental]
- PRs/threads experimentais relacionadas: [#1](https://github.com/LMhdez/gaslux/pull/1), [#2](https://github.com/LMhdez/gaslux/pull/2), [#3 (issue)](https://github.com/LMhdez/gaslux/issues/3), [#34](https://github.com/LMhdez/gaslux/pull/34), [#159](https://github.com/LMhdez/gaslux/pull/159), [#160](https://github.com/LMhdez/gaslux/pull/160), [#162](https://github.com/LMhdez/gaslux/pull/162). **Consultar HEAD, estado de merge, logs e branches antes de reutilizar.**
- Evidência histórica de CI para contexto: [Actions](https://github.com/LMhdez/gaslux/actions/runs/44125124789); a existência ou êxito do workflow não certifica todas as etapas. [PENDENTE: rever job e artefactos exactos.]

## 3. Arquitectura de arranque
**Estratégia:** GRUB Arch próprio/EFI e BIOS conforme implementação efectivamente verificada; não reutilizar dpkg/shim Debian. **Modo:** BIOS/MBR e UEFI/GPT a investigar/testar; nenhuma combinação declarada estável no Gaslux.
[DOCUMENTADO/pendente por mídia] Em BIOS o arranque envolve MBR/PBR, BCD e eventual cadeia GRUB; em UEFI começa em entradas NVRAM/ESP, sem sobrepor `EFI/Microsoft`. Os caminhos são mutuamente distintos. Recusar associações firmware/tabela não ensaiadas. Não alterar chaves Secure Boot ou privilégios de arranque automaticamente.

## 4. Estrutura, identidade e autenticação da ISO
- Artefacto: `não fixada em release-config.json`.
- SHA-256 fixado: `PENDENTE`; tamanho exacto: `PENDENTE` bytes. [PENDENTE — não inventar valor nem usar versão móvel].
- Investigar *na versão exacta* mapa ISO9660, El Torito BIOS, EFI image/BOOTX64.EFI, localização de kernel e initramfs, squashfs/stage2, ficheiros de configuração e `os-release`, manifestos e cadeia de assinatura. Registar comandos de leitura e hashes dos ficheiros internos depois de autenticar a ISO. [PENDENTE até análise de artefacto]
- Distinguir ISO Live, instaladora, netinstall e imagem especializada; não presumir layout constante nem nome dos componentes entre releases.

## 5. Sequência Windows → Linux sem USB
1. [IMPLEMENTADO — padrão Gaslux] Validar Windows, disco, firmware, encriptação, WinRE/BCD, assinatura do catálogo e posse da transacção.
2. [PENDENTE de ensaio específico] Autenticar ISO, mapear todos os ficheiros de arranque internos e provar que kernel/initramfs acedem à ISO ou ao staging no primeiro reboot. Comparar loopback GRUB, extração controlada de kernel/initramfs e cadeia EFI própria: seleccionar apenas método comprovado pela versão exacta. **Parâmetros de kernel/IDs: PENDENTE**; nunca fabricá-los.
3. [IMPLEMENTADO — arquitectura] Preparar rollback durável ANTES do primeiro shrink/EFI/BCD; publicar plano autenticado e checkpoint; preservar loader Windows.
4. [PENDENTE] Arrancar Linux Live real (SeaBIOS ou OVMF conforme gate), verificar identidade da mídia, serial/GUID/offsets, montagens read-only e handoff, antes de qualquer escritor.
5. [PENDENTE] Executar instalador nativo com target possuído, depois primeiro boot sem ISO e reentrar Windows com prova independente.
6. [BLOQUEADO] Se falta driver de FS no initramfs, ISO invisível, BootNext sem recuperação, Secure Boot incompatível, identidade divergente ou Windows encriptado sem autorização segura: abortar sem escrita.

## 6. Instalador nativo e automação
**Instalador:** Archiso real, pacstrap/pacman como estratégia proposta na issue #3; eventual Calamares da ISO oficial exige auditoria separada.
**Mecanismo previsto:** Autenticar handoff da mini-ISO Debian para Archiso original; verificar kernel/initramfs, pacstrap/pacman, mirror e pacotes antes de criar target; recusar Secure Boot não suportado.
[INVESTIGAR] Ler fontes upstream/versão binária efectiva, argumentos ou API suportados, modo unattended, ficheiros YAML/JSON/scripts declarados, mapeamento de contas/UID, locale, teclado, fuso horário, password hashing e grupos, pacote manager, formatos root/ESP e tratamento de erros. Não usar cliques por coordenadas sem estado observável: identificar janelas/elementos e pré/pós-condições; qualquer click manual não é estratégia de produção unattended. Não escrever um pseudo-instalador que só copia raiz Live.

## 7. Particionamento e protecção de Windows
[CONTRATO] Capturar disk serial, firmware, tabela e sector real; comparar GUIDs/assinatura, início/tamanho exacto em bytes e todas as partições; possuir explicitamente cada intervalo afectado. Nunca mudar ESP/EFI Windows, OEM, Recovery, WinRE, BCD, BitLocker/Device Encryption ou discos não seleccionados. MBR: validar quatro slots, primária activa, partição estendida/lógicas/EBR e endereçamento; recusar qualquer cadeia EBR sem método testado. GPT: validar primária/secundária, GUIDs, ESP, NVRAM e limite do resize. Segundo disco exige o mesmo nível de identificação e prova de boot. [BLOQUEADO quando não comprovado]

## 8. Configuração instalada e primeiro boot
Verificar vmlinuz-linux-cachyos, initramfs, pacman DB, mounts, kernel, network, entrada Windows e boot após update. [PENDENTE — exigir evidência de comandos executados no convidado, versões e verificações independentes] Aplicar locale, teclado, timezone, password e permissões de forma transaccional; verificar também instalação real de pacotes, serviços, fstab por UUID e root montada. Sem ISO montada no boot de aceitação.

## 9. Bootloader, kernel e manutenção
GRUB Arch próprio/EFI e BIOS conforme implementação efectivamente verificada; não reutilizar dpkg/shim Debian. Manter Windows Boot Manager intacto, cópias EFI/boot code apenas onde a transacção detenha posse, e entradas Windows válidas. Revalidar entradas e hashes antes/depois da instalação e de cada update de kernel/loader. Hooks APT/dpkg de Mint/Zorin não são transferíveis sem adaptação a pacman, distinst ou Atomic. [PENDENTE — prova por distro]

## 10. Actualizações e desinstalação
Testar upgrade de pacotes, regeneração de initramfs, kernel novo, loader novo, reboot Linux, reboot Windows e operação de remoção. Backup imutável de EFI/BCD/MBR/NVRAM e ownership por transacção; a desinstalação não pode apagar um artefacto partilhado/unowned. Reinicializar a verificação Windows/WinRE após remoção. [PENDENTE — não inferir de update numa raiz Linux isolada]

## 11. Recuperação e rollback
Antes da mutação: baseline geométrico/WinRE/BCD/ESP ou MBR, encriptação, estado boot, hashes, snapshot de VM e recovery runtime. Em cada fase: checkpoint durável; em falha, compensação inversa apenas sobre recursos possuídos, revalidar disco e sector, recuperar arranque e medir o Windows após reinício verdadeiro. Queda de energia e falha parcial EFI/rede são testes obrigatórios. Sem arranque Windows e comparações de integridade não existe rollback COMPROVADO. [BLOQUEADO para hardware real]

## 12. Código Gaslux reutilizável
[IMPLEMENTADO — caminhos confirmados pela documentação do projecto; conferir conteúdo/ref de cada um] `Installation/` (plano/ledger), `Scripts/modules/` (PowerShell, storage/rollback), `Scripts/uefi/`, `assets/live/` (verificação/handoff/first boot), `schemas/`, `iso-tools/`, `Libertix.Tests/`, `PowerShell.Tests/`, `auto_tests/`. Preservar o fluxo Mint/Zorin e separar módulos específicos da família Linux.

## 13. PRs, branches e commits a reutilizar
#1, #2, #3 (issue), #34, #159, #160, #162. Resolver IDs, HEADs, base empilhada e diffs efectivos no momento da implementação; não aplicar commits de PR antigos cegamente. A PR #7 foi integrada em `dev`; `main` não contém necessariamente o mesmo `AGENTS.md`. Reaproveitar somente partes cujo comportamento foi confirmado e não duplicar guardas.

## 14. Problemas conhecidos e causas
Rootfs Live Archiso não é target instalado; CI de GPT/ext4/Windows não demonstra pacstrap ou Linux instalado. Problemas gerais: parâmetros de initramfs desconhecidos, Windows ISO/UEFI prompt, discos que mudam de ordem, entrada NVRAM que não persiste, partição estendida difícil de compensar, confiança Secure Boot incompleta, instaladores que reformatam ESP/Windows por defeito. A causa exacta de uma falha é PENDENTE até log + reprodução + commit.

## 15. Soluções tecnicamente verificadas vs. hipóteses
[IMPLEMENTADO] Existem protecções de plano, state ledger, catálogo assinado e caminhos firmware Gaslux (ver ARCHITECTURE). [PENDENTE] A adaptação ao instalador CachyOS e estratégia USB-free do artefacto exacto não estão comprovadas nesta investigação. Não confundir existência de scripts com execução de instalação nativa.

## 16. Matriz de compatibilidade
| Ambiente | Compatibilidade no Gaslux | Gate |
|---|---|---|
| Windows 10 BIOS/MBR | PENDENTE | slots/EBR/sector real/MBR/PBR/BCD |
| Windows 10 UEFI/GPT | PENDENTE | ESP/NVRAM/BCD/WinRE/Windows boot |
| Windows 11 UEFI/GPT | PENDENTE | TPM/BitLocker/ESP/WinRE/Secure Boot |
| Segundo disco | PENDENTE | serial real e BootOrder independente |
| Secure Boot | BLOQUEADO até cadeia validada | prova de loader instalado, sem enrollment manual |
| BIOS/GPT ou UEFI/MBR | BLOQUEADO sem teste explícito | nunca converter automaticamente |

## 17. Testes existentes e evidências
- [Actions histórica](https://github.com/LMhdez/gaslux/actions/runs/44125124789): **COMPROVADO somente para as verificações que o job e os artefactos realmente contêm**, e sujeito a revalidação do HEAD actual.
- [ISSUE #3](https://github.com/LMhdez/gaslux/issues/3) indica gates não resolvidos; PRs citadas acima oferecem trabalho experimental, não prova universal.
- [PENDENTE] Associar manifesto de artefactos, digest, SHA exacto do workflow e nível de evidência (fixtures vs Live vs instalado vs dual boot vs rollback).

## 18. Testes adicionais obrigatórios
Lint/documentação e contratos C#/Pester/Python/Bash; autenticação ISO offline; VM descartável com ISO real; primeiro boot sem ISO; Windows 10 BIOS/MBR onde elegível, Windows 10 e 11 UEFI/GPT; disco único/segundo disco, partições complexas, Secure Boot admissível; update/reboot de kernel e loader; reinstall/uninstall; falhas de hash, disco permutado, ISO truncada, rede ausente, SIGKILL/power-cut e recovery BCD/WinRE. Escritas somente em VM autorizada, sem discos host. [PENDENTE]

## 19. Plano incremental de implementação
(1) Confirmar HEAD e upstream/media fixada; (2) automatizar inspecção read-only + hashes; (3) testes negativos dos gates; (4) validar handoff em Live; (5) autorizar escritor apenas sobre VM com snapshot e identidade comprovada; (6) executar instalador real; (7) provar primeiro boot sem ISO; (8) dual boot Windows; (9) update e reboot; (10) rollback completo; (11) revisão humana. Cada etapa deve deixar evidência ligada a commit, run, artefactos e manifestos; nunca continuar numa falha.

## 20. Critério objectivo de estabilidade
Não basta existir ISO/hash válido, CI verde, Live boot ou raiz extraída. Requer ISO oficial autenticada, instalação nativa de CachyOS numa VM descartável Windows realmente instalado, boot Linux e Windows independentes, kernel/bootloader actualizados, Windows WinRE/BCD/ESP preservados, uninstall e rollback completos, incluindo injecção de falhas e testes negativos dos layouts suportados. Hardware só depois de backup/restauro sob autorização explícita.

---

## Anexo técnico — Archiso 260809, Calamares e pacstrap partilhado (19-11-2026)

### Instalador concreto e alternativa
[DOCUMENTADO upstream] [`CachyOS/cachyos-calamares/settings.conf`](https://github.com/CachyOS/cachyos-calamares/blob/cachyos/settings.conf) define os ecrãs `welcome → locale → keyboard → partition → packagechooser → netinstall → users → summary` e a execução `partition → mount → initialize_pacman → pacstrap → ... → fstab → initcpio → users → bootloader → services-systemd → umount`. A variante `settings_online.conf` inclui escolha explícita de bootloader e desktop. Isto confirma que a distribuição usa **Calamares com módulo pacstrap**, não uma cópia genérica da raiz Live. [PENDENTE] fixar commit e versão exactos do Calamares/Archiso **dentro da ISO 260809**; os ficheiros upstream podem mudar.

[IMPLEMENTADO apenas em branches] A [PR #248](https://github.com/LMhdez/gaslux/pull/248), HEAD `c5b3246dc8df9873015291dbb64a3c0ddecc8613`, acrescenta o hash `installedConfiguratorSha256` ao grant Ed25519 para `cachyos_configure_installed.py`, que já era copiado para o guest. O erro anterior `guest program manifest is incomplete or has unexpected entries` foi uma recusa correcta antes de pacstrap, causada pela allow-list do programa incompleta. Reutilizar `auto_tests/tools/cachyos_windows_shared_root_pacstrap_host.py`, `cachyos_windows_shared_cow_grant.py`, `gaslux-cachyos-shared-root-install.sh`, `cachyos_configure_installed.py`, verificados na branch da PR. A chave de laboratório **não** estabelece uma autoridade de assinatura Windows de produção.

### Mídia e ensaios realmente concluídos
[COMPROVADO em CI, não catálogo] CachyOS Archiso ISO **260809**, SHA-256 `959f6577f45e25ee9fd8c220fd221b08e4ea79412c7315c0f922dd6d86d5e33c`, verificado nos [logs #44563479551](https://github.com/LMhdez/gaslux/actions/runs/44563479551), PR #42 HEAD `9726bc74416ea235a5957a1f7d95f35807f679c3`. Em QCOW2 **só-Linux**, a execução arrancou Archiso oficial, completou pacstrap, GRUB EFI e boot autónomo do kernel LTS; aplicou update pacman em child COW, reiniciou Linux e provou recuperação da baseline por descarte de overlay. [Artefacto #14554036041](https://github.com/LMhdez/gaslux/actions/runs/44563479551/artifacts/14554036041). Não há Windows neste teste.

[COMPROVADO com âmbito separado] [Run #44571015093](https://github.com/LMhdez/gaslux/actions/runs/44571015093), job `real-windows10-archiso-pacstrap-and-discard`, **SUCCESS**, [artefacto #14556716731](https://github.com/LMhdez/gaslux/actions/runs/44571015093/artifacts/14556716731): Windows 10 genuíno em QCOW2, quinta ext4 possuída, `pacstrap` real e arranque mínimo read-only do kernel/systemd instalado, verificação de backing/ESP/BCD/WinRE e descarte do COW com Windows baseline novamente arrancado. Os logs declaram explicitamente: **não comprovados** bootloader nativo no disco Windows, primeiro boot completo, menu de dual boot, actualizações partilhadas e rollback in-place. Recuperar por descarte de COW não equivale a desfazer alterações in-place num sistema real.

### One-shot: sequência segura específica
1. Obter ISO imutável exacta e validar assinatura/proveniência upstream além do SHA local; descobrir Archiso `archisobasedir`, kernel/initramfs e mecanismo de montagem **directamente na ISO**. Não inventar `archisolabel` ou flags.
2. Reutilizar `gaslux_candidate_handoff.py` para diagnóstico e o grant Ed25519 experimental da PR #248 após auditar autoridade/nonce/expiração e binding ao plano. Bloquear Secure Boot se não existir bootchain validado.
3. Revalidar convidado: número 5/GUID/offsets ext4, Windows partições #1–#4, serial exacto do disco, COW exclusivo, estado Windows/EFI/BCD/WinRE, checkpoint de rollback. Se qualquer campo divergir, abortar.
4. Executar pacstrap com pacman/mirrors **só na quinta ext4**; aplicar configurador autenticado e testar identidade de kernel/root/conta/mounts. Sem `/dev/sda` presumido.
5. Acrescentar bootloader GRUB Arch-owned sem escrita sobre Windows EFI/BCD; boot autónomo Linux e Windows a partir do mesmo COW; update pacman + reboot de ambos; rollback in-place e compensação contra falhas. **Só após etapa 5** rever gates da [issue #3](https://github.com/LMhdez/gaslux/issues/3).

## Safe extraction — disposable root/ESP blocker (2026-12-24 UTC)

On current `dev` at `40436377e11b5f5f6cc436e774319204e26bf88f`, the CachyOS preflight is diagnostic-only and does not expose a writer. Rechecked 2026-12-24 against open PR #358 exact head `f59b1837c6ab9385efa33cd29ff5724b93ccb71e` (base #349 head `097a8c16726b89a6ba2be4af469ea438f0345d17`): its inherited UEFI lab writer checks the in-guest VM sentinel, virtualization type, root/ESP filesystem UUIDs and a transaction marker. It does not authenticate disk GUID/PARTUUID or bind either mounted filesystem to a job-owned disposable image/FD. VM detection, UUID matching and a guest marker do not exclude physical-disk passthrough. **The PR #358 writer remains unsafe to run** until independently authenticated root/ESP-to-disposable-image binding is enforced before `grub-install`.

This dev change only adds **constant diagnostic labels**, not evidence-derived checks: `probe_cachyos` collects no root/ESP backing evidence, and the reported false fields do not enforce a writer gate. No writer authorization is granted. The change does not port or invoke the PR writer or add storage operations. PR #358's offline-only code also is not a substitute for host-to-guest backing-device proof.

### Further PR #358 extraction review (2026-12-24 UTC)

At exact head `f59b1837c6ab9385efa33cd29ff5724b93ccb71e`, no additional code or CI was imported:

- `compare_synthetic_snapshots` compares caller-supplied sampled claims; its report explicitly leaves QEMU-to-disk binding, complete sector coverage, physical ownership and authorization false. It is not independent measurement.
- `preview_efi_cleanup_owned_files` performs a read-only inventory against caller-supplied hashes/marker, but reports only `LOCAL_STAGED_METADATA_ONLY`; historical transaction ownership and physical ESP identity remain false. It cannot safely authorize cleanup.
- `grub_source_readiness` is tied to the inherited #349 writer source blobs, which are absent from current `dev`; it reports unpinned GRUB and `canRunGrubInstall=false`. Its associated tests cannot be transferred unchanged.
- The #358 workflow admits only its exact PR head/base branch pair, so copying it to this dev candidate would not provide a functioning CI gate.

These diagnostics are deny-only but do not materially reduce the root/ESP disposability blocker. The required host-attested binding of both guest partitions to a disposable image, enforced before writer invocation, is absent; the inherited writer remains unavailable/unsafe. No diagnostic or writer path was executed and no host/device writes were attempted.

### Feasibility result — no guest-only writer redesign (2026-12-24 UTC)

The proof cannot be established by strengthening the current guest checks. In exact #358 head `f59b1837c6ab9385efa33cd29ff5724b93ccb71e`, `check_host()` relies on a consent environment variable and `systemd-detect-virt`; `verify_mounts()` checks block-device filesystem UUIDs against the plan and a guest marker before `apply_vm_lab()` calls `grub-install`. A VM can still be configured with a host physical block device, and guest-visible UUIDs/markers do not reveal that backing.

The existing `dev` host observer (`auto_tests/installer_observer/host_qemu_fd_evidence.py`) explicitly reports `deviceFdAssociationProven=false`, `vmDiskBindingProven=false`, and `writerAuthorized=false` (QMP-to-FD association is not independently bound). #349's source-pinned manifest likewise states `espIdentityAuthority=CLAIMED_NOT_FD_AUTHENTICATED` and `rootAndEspOwnershipIndependentlyProven=false`. Its source audit is not destination authority.

Minimum prerequisites before redesign can admit even a disposable lab writer:

1. A trusted host controller must launch QEMU only against a per-run private regular-file disk/overlay and private OVMF vars, reject every host block-device/passthrough backend, and independently bind the live QEMU process and guest block backend to the exact open image FD/inode. QMP text alone is only a claim.
2. That controller must derive GPT disk GUID/geometry and root/ESP PARTUUID plus filesystem UUID from the same pinned disk image, then cryptographically bind those identities to the guest's observed root and ESP devices, transaction ID, fresh nonce, snapshot identity and run expiry. An environment sentinel or self-authored JSON cannot supply this trust.
3. Before any write, the guest must verify a one-use authorization signed by a separately protected controller key, scoped to those exact identities and an explicit write allowlist. #358's exact GRUB package, executable and modules also remain unpinned (`grub_source_readiness` reports `canRunGrubInstall=false`); #349 additionally requires measured effective effects and ownership-safe rollback.

No such controller-to-guest attestation or authenticated backend mapping exists in current `dev`, #349, or #358. Implementing only the guest half would still trust attacker-controlled claims, so no writer patch, synthetic authorization test, or CI gate was added. Keep `grub-install` blocked until the host evidence and trust path above exist and can be adversarially tested on disposable CI media.

Related stack freshness remains unresolved: open PR #279 is based on #263's older base `78fceddb85649ce63b58459c75f4668db1446feb`, while #263's current head is `8b82ecdf5c5ef3e7d9d712c5d60b679bb1615f9f`; #279 therefore lacks those later #263 changes until its stack is reconciled. No PR or remote branch was changed here.


---

## Atualização forense — 22-11-2026, PR #314 (histórico datado)

A [PR #314](https://github.com/LMhdez/gaslux/pull/314) permanece **draft**, empilhada sobre a [#279](https://github.com/LMhdez/gaslux/pull/279). O seu HEAD `a341bd059916a151fa49fb58435a69945e005d5a` passou a [Action #45020744228](https://github.com/LMhdez/gaslux/actions/runs/45020744228): **85/85 testes offline** (16 FAT32/QEMU, 17 ESP/RAW/QEMU, 23 ETW-01, 29 BCD A/B). O parecer ETW-01 `APPROVED_OFFLINE_DENY_ONLY` é anterior e não abrange automaticamente os novos ficheiros.

O contrato criado em `auto_tests/tools/cachyos_bcd_esp_provenance_offline.py` lê apenas um **RAW sintético esparso e descartável** de 128 GiB, com FD já aberto, GPT primária/secundária, ESP FAT32 e mapeamento de clusters BCD. O relatório de claims QEMU não consulta um QEMU real nem demonstra o vínculo `blk`→FD/disco Windows. Nada disto autentica os snapshots históricos QCOW2, atribui causalmente uma escrita ou demonstra rollback. **A1/A2 desarmado; B1/B2 não iniciado; nenhuma autorização de produção.**

Na mesma PR, os commits posteriores `536b08be`, `c3472c1e` e `f5efccd5` acrescentaram recusa explícita de Linux `O_PATH`, regressão e documentação: `F_GETFL & O_ACCMODE == O_RDONLY` não é suficiente porque `O_PATH` devolve também máscara zero. A leitura acabaria em EBADF, mas a recusa deve ocorrer na validação de FD. **CI do novo HEAD confirmada:** [Action #45021184614](https://github.com/LMhdez/gaslux/actions/runs/45021184614), `SUCCESS`, 86/86 testes offline (16 FAT32/QEMU, 18 ESP/RAW, 23 ETW, 29 BCD A/B), Ruff e compilação aprovados. [Pedido de reauditoria diferencial](https://github.com/LMhdez/gaslux/pull/314#issuecomment-7078980928) publicado para a Safety; não equivale a validação de guest Windows/QEMU histórico. A Safety deve rever apenas este diferencial e as fronteiras ESP/RAW/QEMU, sem reabrir ETW-01. Consultar [contrato técnico da PR](https://github.com/LMhdez/gaslux/blob/test/cachyos-bcd-fat32-trace-correlation-20261122/docs/CACHYOS_BCD_FAT32_QEMU_ETW_OFFLINE.md) e o [índice CI/VM](../CI_VM_EVIDENCE_INDEX.md).

## ONE-SHOT EXECUTION PLAYBOOK
**Pré-requisitos exactos:** acesso GitHub conta LMHDEZ, HEAD `dev` confirmado, `AI_POLICY.md`, `AGENTS.md`, `docs/ARCHITECTURE.md`, `docs/distro-backends/SHARED_CONTRACTS.md`, mídia oficial e digest/assinatura validados; runner VM descartável com QEMU/SeaBIOS/OVMF conforme firmware e snapshot recuperável. Sem estes elementos, STOP.

**Branch recomendada:** `feature/cachyos-native-backend-verified` a partir do HEAD revisto de `dev`, evitando branches empilhadas obsoletas. **PRs candidatas:** #1, #2, #3 (issue), #34, #159, #160, #162. Verificar SHA/head/diff antes do cherry-pick.

**Ficheiros a inspeccionar e possivelmente alterar apenas numa futura PR funcional:** `Installation/`, `Scripts/modules/`, `Scripts/uefi/`, `assets/live/`, `schemas/`, adaptadores de distro e testes. **Não alterar sem gates:** `release-config.json` estável, `EFI/Microsoft`, boot Windows, partições alheias, assinaturas/catálogo e contratos Mint/Zorin.

**Interfaces obrigatórias:** preflight tipado → catálogo assinado/ISO validada → plano e ledger duráveis → handoff autenticado → provisioning de target possuído → instalador nativo → bootloader da distribuição → first-boot evidence → verificação Windows → manutenção/uninstall/rollback.

**Execução faseada e testes:** primeiro `ruff check`, `pytest`, `dotnet test`, Pester e ShellCheck conforme workflows existentes e HEAD; verificar nomes e argumentos reais dos workflows antes de executar. Seguidamente lançar apenas workflow explicitamente autorizado com VM descartável, snapshot e hash. Sucesso de cada fase exige relatório de identidade, logs independentes e hashes; nunca métricas auto-reportadas. A lista de workflows experimentais nas PRs #1, #2, #3 (issue), #34, #159, #160, #162 é *candidata*, não comando autorizado.

**Falhas previsíveis/correcções:** assinatura errada → descartar a imagem; root ISO não visível → corrigir initramfs/handoff antes de escrever; UUID errado → bloquear; ausência de slot MBR → bloquear, não mexer em EBR; instalador tenta reformatar ESP/Windows → bloquear; bootloader incompleto → restaurar só ficheiros possuídos e confirmar Windows; update altera entrada Windows → reverter com checkpoint e negar sucesso.

**Interrupção obrigatória:** qualquer geometria, hash, conta, firma/assinatura, Secure Boot, propriedade, WinRE/BCD ou estado de recuperação não comprovado; Windows sem boot validado; tentativa de usar disco físico; parâmetros, caminhos de ISO ou opções unattended desconhecidos.

**Provas de conclusão:** SHA commit, PR, workflow/run, artefactos e respectivos SHA-256, cadeia de assinatura upstream, serial/GUID/offsets, pré/pós Windows BCD/WinRE/EFI/MBR, arranques Linux e Windows pós-instalação e pós-update, remoção, rollback e relatório independente. **Nunca declarar estável sem a matriz completa.**

## Historical PR consolidation candidate (2026-12-24 UTC)

The isolated, unpublished candidate is based on live `dev` `196ac018a721fb1b8d2cec591c30e6ac7bf096c5`. It adds selected read-only contracts from the current PR snapshots below; it does **not** replace any complete PR, merge source history, authorize writers, or establish production readiness. Source PR heads and their open refs remain unchanged.

| PR snapshot (exact HEAD) | Added here | Deliberately not included / evidence boundary |
|---|---|---|
| #42 `9726bc74416ea235a5957a1f7d95f35807f679c3` | `cachyos-pacman-trust.py`: read-only effective `pacman-conf` policy requiring package signatures and trusted-only package signers; all queries use one sealed config snapshot. `Include` directives are rejected rather than followed. | The digest identifies captured top-level bytes, not trusted configuration provenance. Update, rollback, QEMU, pacstrap and package-operation scripts/workflows remain excluded; no installed CachyOS system is proven. |
| #205 `b373e1f8f6e1dc7069aa53619474b5d7a58593ac` | Signed handoff authentication and synthetic GRUB-entry rendering use sealed Linux memfd inputs. | Latest sealed-memfd changes have not yet been validated on Linux. Prior Windows test results predate this requirement and do not validate them. No EFI chain, source-mount, Windows boot, BCD/WinRE recovery, or root/ESP backing ownership is proven. The test keys are not production trust roots. |
| #56 `5827a7a2666cfd24a98b1e2a1b395fe6db51ef25` | Read-only transaction bridge and guest-evidence binding tools with synthetic tests, included dormant in `auto_tests`; no runtime dispatch imports them. The bridge calls plan/state validators and read-only `validate_sharing`; sharing writers are not invoked. | The tests are Linux-only because the current `dev` plan validator imports `libertix_windows_sharing`, which requires `pwd`. They were not executed on this Windows host. Linux CI is mandatory before reuse; no Linux validation is claimed. The tools return no storage authorization or release eligibility. |
| #314 `7d55bd4a81007dc60df7c2252bb11ca623a2a423` | Pure offline FAT32/BCD mapping, ETW-fixture normalization, and QEMU trace analysis with synthetic byte/document fixtures. | The ESP-provenance/raw-FD analyzer and QEMU host observer are omitted; no host ESP, device FD, QEMU process, or physical disk was opened or measured. These analyzers do not prove a causal process-to-disk write. |
| #180 `c3f6e01cba7da76e01bf6eaa346641dafd949c62` | None. | Host/guest/QEMU observational tooling and its QCOW2/GPT dependencies were not needed by the selected pure contracts and are not represented as integrated. |
| #263 `8b82ecdf5c5ef3e7d9d712c5d60b679bb1615f9f`; #279 `cc700fcac9172edce3a432bf26a188d3735224e5` | None. | The BCD A/B QEMU host harness and associated operational workflow are omitted; #279's head also lacks newer #263 source. No BCD A/B integration is claimed. |
| #349 `097a8c16726b89a6ba2be4af469ea438f0345d17`; #358 `f59b1837c6ab9385efa33cd29ff5724b93ccb71e` | None. Their blockers remain documented above. | The inherited GRUB writer and related writer workflows are excluded. Root and ESP are not independently bound to a job-owned disposable backing target; do not run or treat the writer as safe. |

Current signed-handoff and Pacman policy tests require Linux sealed memfds. Windows verifies only explicit non-Linux fail-closed behavior; prior Windows signed-test results predate sealed inputs and do not validate the current verification path.

Mandatory Linux validation for #56 must install OpenSSL and run from the repository root: `PYTHONPATH=auto_tests python -m unittest test_cachyos_windows_transaction_bridge test_cachyos_windows_guest_evidence_binding -v`. The suite must execute, not skip, both Linux-only test classes. This candidate has not run that command on Linux.

Mandatory Linux validation for sealed input handling must run the Pacman, signed-handoff, signed-GRUB, and bridge test files with OpenSSL available. These latest changes have not been validated on Linux.

This table records only selected code and preserved limitations, not full PR equivalence. The candidate is local-only: no source branch was updated, no PR was opened or closed, and no real-device, QEMU, pacstrap, or `grub-install` path was executed.
### Authentication review follow-up (2026-12-24 UTC)

- The Pacman guard now rejects an effective `SigLevel` that requires package signatures but lacks `TrustedOnly` or `PackageTrustedOnly`; signature presence alone is not a trusted-key policy.
- The Windows-to-CachyOS bridge consumes the document returned by `AUTH.verify`; it no longer reopens the handoff path for contract checks. The verifier stages key, signature, and handoff bytes in Linux memfds sealed against write, growth, and shrink, then rereads and compares exact captured bytes before OpenSSL verification. Verification fails closed off Linux or when sealing/readback is unavailable; no mutable-path fallback remains. The bridge regression swaps in an unsigned plan-matching document after verification and requires rejection based on the authenticated target identity.
- Pacman policy queries share one sealed memfd containing the captured top-level config; the guard rereads and compares it after sealing, and hashes those captured bytes. It rejects `Include` in all C whitespace/line-boundary forms rather than following mutable external files. This does not authenticate the source config.
- The GRUB renderer reports `signedHandoffVerified` (not `signedSourceVerified`) and labels ISO digest observation as preflight-only. Hashing an ISO before rendering does not bind the same immutable bytes to GRUB's later kernel/initramfs/loopback reads; no measured or authenticated boot chain is implemented.
- `bootNonce` is a signed consistency value compared with the kernel command line only. There is no trusted independent nonce source, expiry field, one-use ledger, or anti-replay service. A matching nonce is **not** freshness evidence and a signed handoff is not immutable-boot authority. Do not grant production or storage authority from these diagnostics; the required external trust source is not implemented.
