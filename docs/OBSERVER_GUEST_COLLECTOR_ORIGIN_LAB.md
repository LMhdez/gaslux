# Guest collector origin laboratory — Linux RAM-only boot

Scope: isolated GitHub-hosted ubuntu-24.04 runner; private 0700 workspace,
temporary 64 MiB sparse regular-file RAW image opened by QEMU with
readonly=on; no installer, Windows, deployment, partitioning, QGA, guest
shell API, network or physical device. NOT_INDEPENDENT / DIAGNOSTIC_ONLY.

Base: `dev`. This branch is rebased onto `dev` and no longer depends on #331,
which is closed. It reuses integrated ProcessSeal, QemuLocalDiskWitness,
LocalSessionPins and LocalTransportWitness; no controller from experimental
#259. It deliberately does not modify the existing paused-QEMU workflow.

## Evidence tiers

1. guestBooted: the serial log shows the `Linux version ` banner printed by
   the test kernel, then a boot UUID on a separate serial console, followed
   by a matching response containing that boot UUID. The banner is checked
   because the kernel prints it before any guest code runs, so a forged init
   marker alone cannot pass as a boot. The kernel command line sets
   `console=ttyS0`, `rdinit=/init`, `panic=1` and `loglevel=7`. The banner is
   a KERN_INFO message (level 6), so a lower console loglevel hides it; an
   offline test fails if the level drops below 6.
2. guestCollectorExecutedObserved: the initramfs /init invokes the test
   collector and a collector-side serial marker is observed. The collector is
   a fixed shell script, not an arbitrary command dispatcher.
3. guestMessageReceived: the host sends a fresh challenge over the
   existing QEMU virtio-serial named port and checks a bounded response,
   expected collector hash, session, transaction, VM test label and sequence.
4. hostQemuPeerAuthenticated: SO_PEERCRED identifies the local HOST QEMU
   process, whose pinned PID/start ticks/executable and file descriptor are
   checked again by integrated witnesses.
5. guestOriginIndependentlyAttested: FALSE. The same runner compiles the
   initramfs, chooses the kernel, owns QEMU and the disk, issues challenges,
   and controls the ledger and the manifest. A hostile host could forge the
   serial stream, the virtio-serial response and the ledger.

## Host/guest separation and source identity

The workflow installs Ubuntu-packaged Linux kernel, static BusyBox, QEMU,
kmod/cpio/zstd and records kernel SHA-256, initramfs SHA-256, collector SHA-256,
kernel package identity and module count. The kernel is from a package repository
used by the runner; the package installation/runner is NOT a remotely
attested independent trust root. A guest boot_id and collector-side SHA-256
check are consistency markers, not an independent measured boot or immutable
collector identity. Guest ports are only for a single challenge and response;
no host-supplied code/commands run inside the guest.

The durable LabNonceLedger writes one-use nonces under SQLite
synchronous=FULL in the private temp directory; a replay after reopening the
ledger is refused. The same runner/root can replace it. It does not authenticate
an external issuer or prevent a compromised HOST from replaying the entire VM.

All reports retain status=BLOCKED_TRUST_ROOT, guestOrigin=NOT_ATTESTED,
guestChannelAuthenticated=false, guestOriginIndependentlyAttested=false,
diskWritesAuthorized=false, productionInstallationAuthorized=false.

## Negative cases

The offline suite has 24 cases. They cover: A HOST_PROXY_SPOOF, B
OLD_NONCE_REPLAY, C WRONG_VM_SESSION, D COLLECTOR_HASH_MISMATCH, E
TRANSPORT_DISCONNECT, F TRUNCATED_RESPONSE, G FORGED_GUEST_CLAIMS, H
WRONG_QEMU_PROCESS, I WRONG_DISK_FD, J SESSION_REUSED, K
STAGED_KERNEL_EXISTS, L STAGED_KERNEL_UNSAFE, M PACKAGE_KERNEL_UNAVAILABLE
and GUEST_KERNEL_VERSION_INVALID, N GUEST_KERNEL_LOGLEVEL_HIDES_BANNER.

- J: a session that comes back with a different nonce is refused, both on
  the live ledger and after reopening it.
- K: the staged kernel is a private 0600 copy with one link and cannot be
  staged twice.
- L: the staged kernel is refused when its permissions are open, when it is
  a symlink and when it has a hardlink.
- M: staging needs a real package kernel with a valid release name.
- N: the QEMU kernel command line must keep a console loglevel of at least 6,
  because the kernel prints the `Linux version ` banner at KERN_INFO.

HOST process/disk checks also reuse the already integrated QEMU/FD witness.
These cases prove parser and local-contract refusal, not independent Guest
provenance.

CI uses one QEMU boot in a single job, never concurrently with the paused
QEMU workflow in the same branch. The private disk is checked byte-identical
before/after; evidence is small, hashed and runner-generated, unsigned.
No merge or write authorization should follow CI alone. Request independent
GASLUX-SAFETY review of the exact HEAD and artifact after a successful run.
