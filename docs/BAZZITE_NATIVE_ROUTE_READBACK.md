# Bazzite 45 native route investigation: pinned official sources

Experimental read-only evidence. This branch is stacked on Bazzite #262 and
does not modify #250, #262, #280, Safety or Observer, Windows or a bootloader.

## Exact upstream byte sources

Workflow bazzite-native-route-readback.yml downloads only five Markdown
sources using immutable commits and compares their Git blob SHA-1 identity
with GitHub API metadata. It emits measured SHA-256 for each document.
The Bazzite docs commit was marked GitHub-verified; the bootc docs
commit was not. A pinned Git blob does not independently attest a live
Anaconda/bootc executable or authorize host/guest activity.

Bazzite docs source:
https://github.com/ublue-os/docs.bazzite.gg/commit/1a9b77a0633443424e9c939cf4bd50718d1c79a5

bootc docs source:
https://github.com/bootc-dev/bootc/commit/0fe7b14f29f1a8e6868462a170b165611992e901

Historical Bazzite 45.20261117.1 ISO signature, OCI signature and embedded
payload readback already exist in Actions #44759529218. They are not rerun
or used as a grant of trust by this source-only job.

## Grounded conclusions

- ISO45: Bazzite documents only automatic partitioning in modern live
  installers; selecting a whole drive is warned as erasing its content.
  It documents a misleading Windows EFI format label. There is no
  demonstrated custom GPT 4-6 route or exact EFI write-set.
- ISO45 automatic Windows dual boot: officially described with pre-shrink
  in Windows, but not demonstrated safe under Gaslux transaction and
  recovery requirements.
- Legacy ISO: Bazzite documents Blivet-GUI manual partitioning. The exact
  legacy ISO42 in the Gaslux historical lab has no independent upstream
  signature and cannot be promoted by signed ISO45 evidence.
- Generic bootc to-disk: its official manual states the entire selected
  device is wiped. Not suitable for Windows-preserving dual boot.
- Generic bootc to-existing-root: upstream states it wipes /boot. Not
  suitable as a conversion of an existing system or Windows partition.
- Generic bootc to-filesystem: can install into externally mounted and
  prepared filesystems and ESP, but its compatibility with the exact
  Bazzite OCI, Btrfs layout, bootloader, updates and dual boot remains
  UNPROVEN. This is the most promising separate research route.

The offline readback returns six classifications but always keeps
installationAuthorized, partitionWriteAuthorized, gptMetadataWriteAuthorized,
windowsEspWriteAuthorized, nvramWriteAuthorized,
secureBootEnrollmentAuthorized and guestCommandChannelAuthorized FALSE.
A valid report exits 2; an altered source/unknown file exits 3.
No action is executed against any guest, QEMU, ISO, disk or NVRAM.

## Next experiment, NOT yet authorized

Ask Safety/Observer to establish independent protected read-only guest
provenance: reviewed bootc executable/version bound to the signed Bazzite
OCI, a disposable isolated QCOW2 with stable physical identity and no
Windows disk, source and destination sector evidence, unique guest
collector channel, restricted methods, bounded one-time transaction, and
immutable post-read measurements. First inspect whether this exact Bazzite
image actually supports bootc install to-filesystem and can target its
own ESP and the intended Btrfs root with no foreign EFI/NVRAM writes.
Do not run installation, Blivet mutators, formatting, bootloader updates
or privileged shell simply to find this out. A separate writer approval,
Windows VM rollback and dual-boot proof would be needed later.

Official references:
https://docs.bazzite.gg/General/Installation_Guide/install-guide/
https://docs.bazzite.gg/General/Installation_Guide/legacy-install/
https://bootc.dev/bootc/man/bootc-install-to-disk.8.html
https://bootc.dev/bootc/man/bootc-install-to-filesystem.8.html
https://bootc.dev/bootc/man/bootc-install-to-existing-root.8.html


## Atualização de evidência — 22/11/2026: OCI/RPM versus deployment

COMPROVADO APENAS NA ORIGEM: a Actions
https://github.com/LMhdez/gaslux/actions/runs/45024613641
revalidou a assinatura Cosign, a atestação GitHub/SLSA, o manifesto OCI por
digest imutável, a configuração e 256 layers/DiffIDs. O pacote real
bootc-0:1.17.1-1.fc45.x86_64 foi identificado na RPM DB da imagem
usr/lib/sysimage/rpm-ostree-base-db/rpmdb.sqlite; o SHA-256 RPM de
/usr/bin/bootc coincide com o ELF medido
f8944e5431de613133aa56bd7ac623dcf223f40ec3745a8c87b9cdcff4956e08.
Artefacto original #14755572085: ZIP SHA-256
3a9ba3d8560918333640addcc6f4e4caa901581ee568227fda9ce4e4acf1ee88.
A presença de uma página de manual bootc-install-to-filesystem não comprova
a operação runtime nem um deployment Atomic.

CONTRATO DE FRONTEIRA (DENY ONLY): o módulo
auto_tests/bazzite_deployment_provenance_boundary.py valida o JSON do
artefacto histórico fixado pelo seu SHA-256
03790bd39a06943d3d9abc6dcd86dfb0c88ca52508e4ee2df9a9ce5bb156a4c9,
e não promove alegações do guest/runner a provas. Não executa QEMU,
bootc, Anaconda, disk writer ou bootloader. Resultado esperado:
SOURCE_ARTIFACT_MATCHED_DEPLOYMENT_UNPROVEN (exit 2, não autorização).
Relatório autoafirmado: BLOCKED_UNAUTHENTICATED_DEPLOYMENT (exit 3).

REPETIÇÃO HISTÓRICA RETIRADA (27/12/2026): o artefacto #14755572085 já não
existe; a API GitHub devolve 404. O workflow
.github/workflows/bazzite-deployment-provenance-readonly.yml foi removido
e já não descarrega nada. O módulo e os testes offline mantêm-se no
repositório. O workflow
.github/workflows/bazzite-native-route-readback.yml corre agora os testes
de recusa que não precisam do artefacto
(`test_substituted_source_bytes_never_count_as_signed_oci` e
`test_duplicate_json_key_rejected`). Esta repetição de bytes herdava a prova
do run de origem e não revalidava as assinaturas.

BLOQUEADO: não existe testemunho autenticado de instalação nativa
Fedora Atomic, QCOW2 pós-escrita, identidade FD-QEMU/disk GUID, deployment
OSTree, binário instalado, GPT/ESP pós-instalação, BootOrder, Linux boot,
Windows boot, atualização ou rollback. Todos os flags de instalação,
partição, ESP, NVRAM, canal guest, deployment, boot e estabilidade continuam
false. A auditoria Safety Lane 2, comentário
https://github.com/LMhdez/gaslux/pull/320#issuecomment-7080109724,
classifica destino e recuperação como INSUFFICIENT_EVIDENCE.
O próximo passo de execução depende de um controlador independente
Safety/Observer, prova de ownership do QCOW2/FD e um checkpoint de
recuperação; não reinterpetar JSON ou fixtures como prova de deploy.


## BZD-QCOW2-DEPLOYMENT-READBACK-01 — CLI de diagnóstico sem escrita

O leitor preexistente `auto_tests/bazzite_qcow2_deployment_readback.py`
aceitava `--output <path>` e escrevia diretamente no pathname indicado.
Se fosse executado com privilégios, esse pathname poderia identificar um
ficheiro não pertencente à transação, mesmo estando proibida qualquer
instalação. Esta foi uma lacuna concreta na superfície de diagnóstico,
não evidência de que algum disco real tenha sido alterado.

O CLI devolve agora exclusivamente o JSON de recusa em **stdout** e código
de saída 3.
`--output`, `--image` e quaisquer argumentos adicionais são
rejeitados por `argparse` antes de qualquer tentativa de abertura de
ficheiros. A API `inspect_qcow2_fd(fd)` permanece estritamente O_RDONLY
e não aceita pathnames; as suas limitações de origem, detach de QEMU,
backing, GPT efetiva e deployment continuam inalteradas.

O novo teste negativo exige que nenhuma saída seja gravada no diretório
de trabalho e que os bytes de um ficheiro estrangeiro permaneçam intactos
após tentativas com `--output` e `--image`. **Esta correção não autentica
QCOW2, instalação, ESP, OSTree, checkpoint ou rollback.** A PR #337
continua dependência experimental para o contrato partilhado e não concede
autorização para escrita.


