# Nobara 44

Não usar este documento como autorização de escrita.

O backend experimental integrado em `dev` admite instalação em VM descartável sob autorização explícita de laboratório. Exige UEFI/GPT, GRUB, Secure Boot previamente desativado, uma raiz ext4 única e a ESP existente. BIOS/MBR, UEFI/MBR, BIOS/GPT e Secure Boot ativo são recusados. A instalação de produção permanece bloqueada. [PR #601](https://github.com/LMhdez/gaslux/pull/601) · [Contratos partilhados](SHARED_CONTRACTS.md)

## Mídia e validação

A página atual da Nobara oferece **Desktop** como edição principal, com KDE Plasma e o tema Nobara como opção padrão do instalador. O endereço da antiga edição **Official** publicado no repositório, para a imagem de 28 de agosto de 2026, respondeu HTTP 404 tanto para a ISO quanto para o checksum. O ensaio usa a edição Desktop com a configuração padrão como candidata à experiência Official. [Downloads Nobara](https://nobaraproject.org/download-nobara/) · [Publicação anterior](https://github.com/Nobara-Project/nobara-images/blob/8ba2f612837798ebdb12d618b7e82663a32b161a/web/download.html)

| Dado | Valor |
|---|---|
| Nome | `Nobara-44-Desktop-2026-12-11.iso` |
| Tamanho | 8 328 697 856 bytes |
| SHA-256 publicado | `a52d86db184c71b3ad8e407ee26019b12af4866f00691668213ad8c13d7542af` |
| Volume ISO9660 | `Nobara-44` |
| Kernel e initramfs | `images/pxeboot/vmlinuz` e `images/pxeboot/initrd.img` |
| Payload Dracut | `LiveOS/squashfs.img` |

O [ensaio QEMU/OVMF](../../.github/workflows/gaslux-nobara-live.yml) fixa o tamanho e o checksum publicado pela Nobara. O [harness partilhado](../../auto_tests/tools/gaslux_candidate_live_boot.sh) valida esses bytes antes do arranque e disponibiliza a ISO via virtio em leitura. O GRUB do laboratório passa `root=live:LABEL=Nobara-44 rd.live.image ro` ao Dracut. Em seguida, o [harness de ciclo de vida](../../auto_tests/tools/gaslux_nobara_vm_lifecycle.py) executa a instalação completa em QCOW2 GPT descartável de 35 GiB (com ESP sintética e partições NTFS/WinRE canary), arranque nativo sem ISO por `EFI/Libertix/shimx64.efi`, regeneração `dracut`/`grub2-mkconfig`, `dnf`, segundo arranque com `boot_id` distinto, rollback EFI delegado e verificação offline dos ficheiros Windows sintéticos. O [checksum publicado](https://nobara-images.nobaraproject.org/Nobara-44-Desktop-2026-12-11.iso.sha256sum) é a referência de integridade do ensaio.

## Reutilização e proveniência

- **Hop** fornece a referência Fedora/Dracut para localizar `LiveOS/squashfs.img` e trocar a identificação de mídia óptica por um label acessível ao Dracut. O ensaio usa a lógica de arranque do Gaslux. O fluxo Calamares de Hop comprovado em Debian/CachyOS documenta a substituição do fallback em `EFI/BOOT` e depende da seleção manual do destino. [Dracut no Hop](https://github.com/Arjun-Ingole/hop/blob/0c168a445629f05745f7316860cb10cf226c462f/engine/Catalog.ps1) · [Testes do Hop](https://github.com/Arjun-Ingole/hop/blob/0c168a445629f05745f7316860cb10cf226c462f/docs/TESTING.md)
- **Libertix** é a origem do plano de instalação, catálogo, preparação Windows e recuperação que o Gaslux já incorpora. Esse plano e a cadeia de boot instalada usam o fluxo de extração Debian. [Libertix](https://github.com/ekimiateam/libertix/tree/8ed01b7b272f4ee6dc8b436ff6781cbe128c6b7d) · [Arquitetura Gaslux](../ARCHITECTURE.md)
- **Bazzite** fornece o precedente UEFI/GPT para validar capacidades experimentais. A Nobara usa mídia live Fedora e Calamares, com uma cadeia de instalação distinta do deployment Atomic. **Q4OS** fornece o laboratório partilhado e o precedente para auditar a sequência Calamares e as escritas na ESP. [Bazzite](BAZZITE.md) · [Q4OS](Q4OS.md) · [Gaslux #514](https://github.com/LMhdez/gaslux/pull/514)
- **Nobara** fornece o layout Lorax e o Calamares nativo. O RPM Calamares 3.3.14 da Nobara parte de um commit do fork KaOS e aplica patches Fedora/Nobara. O spec declara GPL-3.0-or-later. Nenhum código ou binário upstream foi copiado para o GASLUX. [Lorax](https://github.com/Nobara-Project/nobara-images/blob/8ba2f612837798ebdb12d618b7e82663a32b161a/lorax-custom/live/efi.tmpl) · [Spec RPM](https://github.com/Nobara-Project/rpm-sources/blob/cfa8fe9f4424b550c1d017b0c3e14e375fd0378e/baseos/calamares/calamares.spec)

## Primeiro gate de instalação

O plano existente converte o staging numa única partição ext4 sob posse da transação. A configuração guiada Nobara reserva uma partição ext4 de 2 GiB para `/boot` e instala a raiz numa segunda partição. O script EFI do Nobara procura a entrada separada de `/boot` no `fstab` e escreve em `EFI/fedora/grub.cfg`. Usar a raiz ext4 única exige que `/boot` seja um diretório da raiz e que o GRUB localize o seu conteúdo pelo UUID da raiz, com o prefixo `/boot/grub2`. Uma mudança isolada de `partitionLayout` deixaria o script EFI a procurar o UUID errado. [Conversão do staging](../../assets/live/libertix-install-main.sh) · [Patch Fedora/Nobara](https://github.com/Nobara-Project/rpm-sources/blob/cfa8fe9f4424b550c1d017b0c3e14e375fd0378e/baseos/calamares/0005-rebase-over-kaos-calamares.patch) · [Guia oficial](https://wiki.nobaraproject.org/en/new-user-guide-general-guidelines)

O [contrato partilhado de provisionamento](../../assets/live/gaslux_backend_provisioning.py) descreve a variante ext4 de raiz única com a ESP já existente em `/boot/efi`, a administração `wheel`, RPM, Dracut e o caminho de configuração GRUB (`grub2-mkconfig -o /boot/grub2/grub.cfg`). O resultado é diagnóstico e mantém `writeAuthorized: false` e `releaseChannelEligible: false`.

O [adaptador Nobara Calamares](../../assets/live/gaslux_nobara_calamares_adapter.py) reutiliza diretamente `plan_target_provisioning` para validar a geometria transacional (recusando `/boot` separado, duplicações, `os-release` divergente, Secure Boot ativo e layouts não UEFI/GPT) e reutiliza [libertix-uefi-bootentries.py](../../assets/live/libertix-uefi-bootentries.py) para inspecionar entradas NVRAM por `PARTUUID` e caminho do loader. A ponte [gaslux-nobara-efi-adapter.sh](../../assets/live/gaslux-nobara-efi-adapter.sh) opera em modo de plano por padrão e delega a escrita em VM descartável (apenas com `GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN=1`) ao [adaptador UEFI existente](../../assets/live/libertix-uefi-adapter.sh), impedindo chamadas diretas do Calamares a `efibootmgr -c/-n/-o/-b` e a sobrescrita de `EFI/BOOT` ou `EFI/fedora/grub.cfg`.

### Configuração da ISO de 11 de dezembro de 2026

A inspeção em leitura do SquashFS da ISO com o SHA-256 acima encontrou a configuração ativa em `/usr/share/calamares`. A sequência de 24 jobs começa com `partition`, `nobaralvm`, `mount` e `unpackfs`. O módulo `unpackfs` usa `/run/rootfsbase`, exclui `/usr/lib/nobara-desktops/` da cópia e conta com `shellprocess@desktop` na sequência. O `mount` regista uma falha de montagem como aviso e pode continuar. É necessária uma confirmação das montagens preparadas pelo GASLUX antes da extração.

Em UEFI, `bootloader.conf` seleciona `sb-shim` com o ID `fedora`. Um teste isolado das funções incluídas na ISO capturou pedidos `efibootmgr -c`, `efibootmgr -n` e a geração de `/boot/efi/EFI/fedora/grub.cfg` mesmo com `installEFIFallback: false`. A fase posterior `shellprocess` também escreve no mesmo caminho da ESP e pressupõe o UUID de `/boot`. Um segundo teste com dados sintéticos confirmou que o gerador `fstab` da ISO aceita a combinação raiz ext4 única e ESP FAT existente e produz as entradas do contrato GASLUX.

| Ficheiro lido na ISO | SHA-256 |
|---|---|
| `/usr/share/calamares/settings.conf` | `fa127c212e186281acff9a33e3d45a59edecf1d5c092a813776945a2dc34c93c` |
| `/usr/share/calamares/modules/partition.conf` | `b7f31ee72cc4ef1c75233ff59b6023d4db3cecbfe28ec1994aa173e55b2655e3` |
| `/usr/share/calamares/modules/bootloader.conf` | `84fd24e3213c44c59ffdf50b07b9e4052385db3c2bba286ca518765aba96f429` |
| `/usr/share/calamares/modules/shellprocess.conf` | `cd250b1723133cf77a43791d8493daa0beecb3005e2a9781ac3565de3e28be7b` |
| `/usr/lib64/calamares/modules/bootloader/main.py` | `61c7bc30af0a525869df355180833bdae2399b2c3bb9dfc3f6a98f28cc96aa2e` |
| `/usr/lib64/calamares/modules/fstab/main.py` | `4bfb79ef92ad03736e4659bd053358ddecb2232e581a5d7332f42b88980f52db` |

O adaptador inclui também: verificação SHA-256 dos 6 ficheiros Calamares fixados (`verify_nobara_calamares_iso_files`), validação de proveniência da ISO fixada (`verify_nobara_iso_provenance`; a Nobara publica `.sha256sum` por HTTPS sem assinatura `.asc` destacada da ISO), validação de chaves `/etc/pki/rpm-gpg/` e política `gpgcheck=1` nos repositórios ativos (`verify_nobara_rpm_gpg_policy`), validação estrita das montagens pré-preparadas (`verify_nobara_premounted_target`), validação de persistência após atualização de kernel/GRUB (`plan_nobara_update_persistence`), verificação estrita de delta real de versão RPM/kernel (`verify_nobara_package_update_delta`, recusando `PASS_NO_VERSION_CHANGE`, modo offline e GPG não verificado), planeamento e verificação de rollback/desinstalação completa (`plan_nobara_rollback`, `plan_nobara_full_uninstall`, `verify_nobara_esp_nvram_rollback`, `verify_nobara_full_uninstall` com limpeza de `BootNext`, restauração de `BootOrder` com `Windows Boot Manager` em primeiro lugar, preservação SHA-256 de `bootmgfw.efi`/`BCD`, marcador `.gaslux-stage-owner` e remoção offline da partição raiz em VM descartável), e auditoria de destino em [gaslux_candidate_target_audit.py](../../assets/live/gaslux_candidate_target_audit.py). A execução direta dos jobs Fedora/Nobara em [gaslux-nobara-install.sh](../../assets/live/gaslux-nobara-install.sh) substitui os overrides Calamares não utilizados.

Os testes de contrato e adversariais cobrem o adaptador, a auditoria do destino, a interpretação dos recibos e o provisionamento. [Testes do adaptador](../../auto_tests/tests/test_nobara_calamares_adapter.py) · [Auditoria do destino](../../auto_tests/tests/test_candidate_target_audit.py) · [Testes dos recibos](../../auto_tests/tests/test_nobara_vm_lifecycle_parser.py) · [Provisionamento](../../auto_tests/tests/test_backend_provisioning.py)

## Aceitação para produção

A atualização dos critérios de aceitação foi integrada pela [PR #612](https://github.com/LMhdez/gaslux/pull/612), do HEAD `1123ede00dde91ed0bf248c313506834ad0c1a7d` para `dev@ee7f4c3b51d69f5de5a1f35b6a9a589799f22f23`; os dez checks pós-merge passaram. Ela não acrescenta prova de guest ou de Windows e não altera o estado experimental do backend.

A evidência de referência é a execução `51374249623` no candidato `b1f011dd7db8d5df8a7c075e7fec188409643567`, integrado em `dev` em `6420463b88dca15ce8442049f749ffcfc0e461e5`. O ensaio QEMU/OVMF/KVM passou instalação, primeiro arranque nativo sem ISO, regeneração de initramfs e GRUB, novo arranque, rollback EFI e preservação dos ficheiros Windows sintéticos. O passo de atualização registou `PASS_NO_VERSION_CHANGE`, a desinstalação `NOT_TESTED_IN_LAB_SCRIPT` e o Windows genuíno `BLOCKED`. [Execução #601](https://github.com/LMhdez/gaslux/actions/runs/51374249623) · [Índice CI/VM](../CI_VM_EVIDENCE_INDEX.md)

Em 2026-12-24 UTC, a execução [51662571893](https://github.com/LMhdez/gaslux/actions/runs/51662571893), no `dev@e9ff6c6b85ce1581da100b7d11d5d536d9da81b2` (não no candidato #619), voltou a passar instalação QEMU/KVM descartável, primeiro boot (`c4b29e3e-f484-4271-aaef-fa4b5409b49d`), regeneração initramfs/GRUB, reboot (`8585c4a7-e73a-48f0-969b-633e2fe8e018`), rollback EFI e integridade dos ficheiros Windows sintéticos. Usou a ISO Desktop fixada pelo SHA-256 `a52d86db184c71b3ad8e407ee26019b12af4866f00691668213ad8c13d7542af`. A atualização não mudou a versão (`PASS_NO_VERSION_CHANGE` em `nobara-release-44-8.fc44.noarch`), a desinstalação completa não foi testada (`NOT_TESTED_IN_LAB_SCRIPT`) e o arranque Windows genuíno não foi demonstrado neste run; portanto não demonstra atualização efetiva nem dual boot Windows/Nobara. Os contratos e o harness de ciclo de vida foram posteriormente endurecidos para recusar `PASS_NO_VERSION_CHANGE`, exigir mudança real de NEVRA/kernel via `dnf check-upgrade` com `gpgcheck=1`, validar persistência pós-update e executar limpeza de `BootNext`/`BootOrder`, verificação de `bootmgfw.efi`/`BCD` e remoção offline da partição raiz em VM descartável — ainda pendentes de nova execução live QEMU/KVM para produzir evidência de guest. [Artefacto](https://github.com/LMhdez/gaslux/actions/runs/51662571893/artifacts/17799574169) · [Índice CI/VM](../CI_VM_EVIDENCE_INDEX.md) · [Nota na #619](https://github.com/LMhdez/gaslux/pull/619#issuecomment-8053385673)

| Critério | Evidência disponível e lacuna para Windows 11 UEFI/GPT |
|---|---|
| `source-authenticity` | Há evidência da ISO fixada e do seu arranque live. Falta comprovar a verificação de proveniência e identidade no handoff iniciado por Windows. |
| `windows-preflight` | Transporte R2 e overlay validados. Faltam o recibo de prontidão do convidado, a integridade de referência e o plano com geometria e posse verificadas. |
| `install` | Instalação comprovada no disco sintético. Falta o handoff USB-free iniciado por Windows com staging próprio e payload preservado durante a formatação. |
| `linux-first-boot` | Arranque nativo sem ISO comprovado no disco sintético. Falta o mesmo arranque no disco Windows genuíno e o acesso com a conta final. |
| `windows-return` | Pendente de arranque Windows genuíno e comparação de GPT, ESP, BCD, WinRE, NTFS, EFI e NVRAM. |
| `linux-update-reboot` | Regeneração e novo arranque comprovados. Faltam alteração efetiva de versão, arranque de ambos os sistemas e prova da persistência EFI. |
| `uninstall-windows-integrity` | Rollback EFI comprovado no disco sintético. Faltam a desinstalação no próprio disco, reposição do extent Windows e arranque com recuperação e integridade verificadas. |
| `fault-injection-rollback` | Existem controlos adversariais de contrato. Faltam interrupções nos limites de escrita e prova da compensação com Windows genuíno. |

O âmbito inicial é Windows 11 UEFI/GPT. Windows 10 UEFI/GPT depende de mídia privada, lícita e verificada para essa versão. O registo formal de evidência exige verificação independente, e a autorização de produção exige todas as provas aplicáveis e aprovação pelo processo de release. [Missão #611](https://github.com/LMhdez/gaslux/issues/611) · [Goal](../autonomy/goal.json) · [Política de release](../RELEASES.md)
