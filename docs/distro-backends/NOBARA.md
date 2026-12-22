# Nobara 44

O candidato Gaslux aceita apenas metadados de laboratório UEFI/GPT, com GRUB e Secure Boot desativado previamente. BIOS/MBR, UEFI/MBR, BIOS/GPT, Secure Boot ativo e a execução de instalação estão bloqueados. Não usar este documento como autorização de escrita. [Contratos partilhados](SHARED_CONTRACTS.md)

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

O [ensaio QEMU/OVMF](../../.github/workflows/gaslux-nobara-live.yml) fixa o tamanho e o checksum publicado pela Nobara. O [harness partilhado](../../auto_tests/tools/gaslux_candidate_live_boot.sh) valida esses bytes antes do arranque e disponibiliza a ISO via virtio em leitura. O GRUB do laboratório passa `root=live:LABEL=Nobara-44 rd.live.image ro` ao Dracut. A VM recebe uma ESP sintética em leitura, NVRAM temporária e nenhuma instalação Windows ou volume de destino. Chegar ao login série comprova apenas arranque live da imagem fixada. O [checksum publicado](https://nobara-images.nobaraproject.org/Nobara-44-Desktop-2026-12-11.iso.sha256sum) é a referência de integridade do ensaio.

## Reutilização e proveniência

- **Hop** fornece a referência Fedora/Dracut para localizar `LiveOS/squashfs.img` e trocar a identificação de mídia óptica por um label acessível ao Dracut. O ensaio usa a lógica de arranque do Gaslux. O fluxo Calamares de Hop comprovado em Debian/CachyOS documenta a substituição do fallback em `EFI/BOOT` e depende da seleção manual do destino. [Dracut no Hop](https://github.com/Arjun-Ingole/hop/blob/0c168a445629f05745f7316860cb10cf226c462f/engine/Catalog.ps1) · [Testes do Hop](https://github.com/Arjun-Ingole/hop/blob/0c168a445629f05745f7316860cb10cf226c462f/docs/TESTING.md)
- **Libertix** é a origem do plano de instalação, catálogo, preparação Windows e recuperação que o Gaslux já incorpora. Esse plano e a cadeia de boot instalada usam o fluxo de extração Debian. [Libertix](https://github.com/ekimiateam/libertix/tree/8ed01b7b272f4ee6dc8b436ff6781cbe128c6b7d) · [Arquitetura Gaslux](../ARCHITECTURE.md)
- **Bazzite** fornece o precedente UEFI/GPT para validar capacidades experimentais. A Nobara usa mídia live Fedora e Calamares, com uma cadeia de instalação distinta do deployment Atomic. **Q4OS** fornece o laboratório partilhado e o precedente para auditar a sequência Calamares e as escritas na ESP. [Bazzite](BAZZITE.md) · [Q4OS](Q4OS.md) · [Gaslux #514](https://github.com/LMhdez/gaslux/pull/514)
- **Nobara** fornece o layout Lorax e o Calamares nativo. O fork oferece GRUB para UEFI, com `installEFIFallback` ativo por padrão no módulo consultado. Os ficheiros e módulos efetivamente distribuídos pela ISO precisam de auditoria própria. Nenhum código ou binário upstream foi copiado para esta alteração. [Lorax](https://github.com/Nobara-Project/nobara-images/blob/8ba2f612837798ebdb12d618b7e82663a32b161a/lorax-custom/live/efi.tmpl) · [Calamares](https://github.com/Nobara-Project/calamares/blob/f8c76a4f9f9a122c6ed2ab293c3115a8eedd1722/src/modules/bootloader/main.py)

## Primeiro gate de instalação

O plano existente cobre uma partição Linux sob posse da transação. Por padrão, a Nobara pede raiz, `/boot` e `/boot/efi`. Antes de executar o instalador, é preciso validar uma configuração Nobara compatível com a geometria comprovada pelo plano e auditar a sequência de módulos da **ISO exata**. A auditoria precisa demonstrar que cada escrita fica dentro dessa geometria e da pasta EFI da transação, incluindo efeitos em `EFI/BOOT`, NVRAM e BootOrder. O ensaio usa Secure Boot desativado porque o processo upstream para Secure Boot ativo inclui matrícula de chaves da Nobara. [Guia oficial](https://wiki.nobaraproject.org/en/new-user-guide-general-guidelines)

Com o gate de escrita satisfeito em ambiente descartável, a aceitação ainda exige Linux instalado, retorno ao Windows, persistência após atualização, desinstalação e rollback verificado. O catálogo e a UI de instalação continuam limitados pelos validadores existentes. [Regras do projeto](../../AI_POLICY.md) · [Índice CI/VM](../CI_VM_EVIDENCE_INDEX.md)
