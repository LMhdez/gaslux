#!/usr/bin/env python3
"""Disposable QEMU/KVM/OVMF lifecycle harness for Q4OS 6.11 r2 (UEFI/GPT).

Executes:
  1. Real Q4OS 6.11 r2 live boot -> gaslux-q4os-install.sh (validates Calamares
     adapter with installEfiFallback=False, extracts squashfs, installs GRUB to
     isolated EFI/Gaslux-Q4OS with --no-nvram, preserves EFI/BOOT/BOOTX64.EFI and
     EFI/Microsoft/Boot/bootmgfw.efi).
  2. ISO-free boot via Gaslux-Q4OS UEFI NVRAM entry.
  3. Real APT package update with version delta + reboot persistence.
  4. Transaction-owned rollback_q4os_efi_or_die + host-verified baseline hashes.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import select
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ASSETS_LIVE = REPO_ROOT / "assets" / "live"

Q4OS_PINNED_SIZE_BYTES = 1847296000
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
TEST_USER = "gaslux"
TEST_PASSWORD_PLAIN = "gaslux-lab-pass"
TEST_HOSTNAME = "gaslux-q4os-lab"


class LifecycleError(RuntimeError):
    pass


def _run(cmd: list[str], *, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        check=check,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def _find_ovmf(ovmf_dir: Path | None = None) -> tuple[Path, Path]:
    if ovmf_dir is not None:
        pinned = (ovmf_dir / "OVMF_CODE_4M.secboot.fd", ovmf_dir / "OVMF_VARS_4M.fd")
        if pinned[0].is_file() and pinned[1].is_file():
            return pinned
        raise SystemExit(f"pinned lab OVMF missing in {ovmf_dir}")
    for c, v in (
        (Path("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"), Path("/usr/share/OVMF/OVMF_VARS_4M.fd")),
        (Path("/usr/share/OVMF/OVMF_CODE_4M.fd"), Path("/usr/share/OVMF/OVMF_VARS_4M.fd")),
        (Path("/usr/share/OVMF/OVMF_CODE.fd"), Path("/usr/share/OVMF/OVMF_VARS.fd")),
    ):
        if c.is_file() and v.is_file():
            return c, v
    raise SystemExit("OVMF firmware not installed")


def _find_secure_vars(ovmf_dir: Path | None = None) -> Path:
    if ovmf_dir is not None:
        pinned = ovmf_dir / "OVMF_VARS_4M.ms.fd"
        if pinned.is_file():
            return pinned
        raise SystemExit(f"pinned lab OVMF Microsoft VARS missing in {ovmf_dir}")
    for candidate in (
        Path("/usr/share/OVMF/OVMF_VARS_4M.ms.fd"),
        Path("/usr/share/OVMF/OVMF_VARS.ms.fd"),
    ):
        if candidate.is_file():
            return candidate
    raise SystemExit("OVMF Microsoft Secure Boot variable template not installed")


def _crypt_sha512(password: str) -> str:
    return subprocess.check_output(
        ["openssl", "passwd", "-6", "-salt", "gasluxlab01", password], text=True
    ).strip()


def _parse_receipt(serial_text: str, phase: str) -> dict[str, str]:
    prefix = f"GASLUX_RECEIPT_{phase}_"
    fields: dict[str, str] = {}
    for raw in serial_text.splitlines():
        line = raw.strip()
        if not line.startswith(prefix) or any(t in line for t in ("echo ", "printf ", "$", ";", "&&")):
            continue
        if "=" in line:
            k, v = line[len(prefix) :].split("=", 1)
            fields[k.strip()] = v.strip()
    if fields.get("RC") != "0":
        raise LifecycleError(f"Phase {phase} missing RC=0 (got {fields!r})")
    return fields


class SerialConsole:
    def __init__(self, cmd: list[str], log_path: Path) -> None:
        self._log = log_path.open("wb")
        self._buf = bytearray()
        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0
        )
        assert self.proc.stdout is not None
        os.set_blocking(self.proc.stdout.fileno(), False)

    def read_until(self, patterns: list[bytes], timeout_s: float) -> bytes:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            ready, _, _ = select.select([fd], [], [], 1.0)
            if ready:
                try:
                    chunk = os.read(fd, 8192)
                except BlockingIOError:
                    chunk = b""
                if chunk:
                    self._log.write(chunk)
                    self._log.flush()
                    self._buf.extend(chunk)
                    for pat in patterns:
                        if pat not in self._buf:
                            continue
                        if b"GASLUX_RECEIPT_" in pat and (pat.endswith(b"=0") or pat.endswith(b"=1")):
                            idx = self._buf.find(pat)
                            after = idx + len(pat)
                            if after >= len(self._buf) or self._buf[after] not in (0x0D, 0x0A):
                                continue
                        return bytes(self._buf)
                elif self.proc.poll() is not None:
                    break
            elif self.proc.poll() is not None:
                break
        raise LifecycleError(
            f"Timeout waiting for {patterns!r}; tail={bytes(self._buf[-1500:]).decode('utf-8','replace')!r}"
        )

    def sendline(self, line: str) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write((line + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def clear_buf(self) -> None:
        self._buf.clear()

    def wait_exit(self, timeout_s: float = 120.0) -> int:
        try:
            rc = self.proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired as exc:
            self.proc.kill()
            self.proc.wait(timeout=15)
            raise LifecycleError(f"Guest shutdown timed out after {timeout_s}s; process killed") from exc
        if rc != 0:
            raise LifecycleError(f"Guest shutdown exited with nonzero status rc={rc}")
        return rc

    def close(self) -> None:
        try:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait(timeout=10)
        finally:
            self._log.close()


BASELINE_KERNEL_PACKAGE = "linux-image-cloud-amd64"
BASELINE_KERNEL_VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z.+~]*-[0-9A-Za-z.+~]+$")
BASELINE_PIN_PATH = "/mnt/target/etc/apt/preferences.d/99-gaslux-lab-baseline"
_TARGET_APT_UPDATE = "env DEBIAN_FRONTEND=noninteractive chroot /mnt/target apt-get update"
BASELINE_GRUB_OVERRIDE = "/etc/default/grub.d/99-gaslux-lab-baseline.cfg"
# Lab-only: select the pinned cloud kernel by its generated GRUB menuentry id (never by
# index), prove grub.cfg carries it, and report the selected ABI.
_LAB_SELECT_BASELINE_GRUB = (
    "lab_select_baseline_grub() {\n"
    "  local abi sub entry cfg=/mnt/target/boot/grub/grub.cfg\n"
    f"  abi=\"$(chroot /mnt/target dpkg-query -W -f='${{Depends}}' {BASELINE_KERNEL_PACKAGE} "
    "| grep -oE 'linux-image-[^ ,(|]+' | head -n1)\"\n"
    "  abi=\"${abi#linux-image-}\"\n"
    "  [ -n \"$abi\" ] && [ -f \"/mnt/target/boot/vmlinuz-$abi\" ] || return 1\n"
    "  case \"$abi\" in \"${GASLUX_LAB_BASELINE_KERNEL%%-*}+\"*-cloud-amd64) ;; *) return 1 ;; esac\n"
    "  sub=\"$(grep -oE \"'gnulinux-advanced-[^']+'\" \"$cfg\" | tr -d \"'\" | sort -u)\"\n"
    "  [ -n \"$sub\" ] && [ \"$(printf '%s\\n' \"$sub\" | wc -l)\" -eq 1 ] || return 1\n"
    "  entry=\"gnulinux-${abi}-advanced-${sub#gnulinux-advanced-}\"\n"
    "  [ \"$(grep -cF \"'$entry'\" \"$cfg\")\" -eq 1 ] || return 1\n"
    "  mkdir -p /mnt/target/etc/default/grub.d\n"
    f"  printf 'GRUB_DEFAULT=\"%s>%s\"\\n' \"$sub\" \"$entry\" > '/mnt/target{BASELINE_GRUB_OVERRIDE}'\n"
    "  chroot /mnt/target update-grub || return 1\n"
    "  grep -qF \"set default=\\\"$sub>$entry\\\"\" \"$cfg\" || return 1\n"
    "  echo \"GASLUX_RECEIPT_INSTALL_BASELINE_ABI=$abi\"\n"
    "  echo \"GASLUX_RECEIPT_INSTALL_BASELINE_GRUB_ENTRY=$entry\"\n"
    "}\n"
)


def validate_baseline_kernel_version(version: str | None) -> str | None:
    if version is None:
        return None
    if not isinstance(version, str) or not BASELINE_KERNEL_VERSION_RE.fullmatch(version):
        raise LifecycleError(f"Invalid lab baseline kernel version: {version!r}")
    return version


def _phase1_install_script(run_id: str, password_hash: str, baseline_kernel_version: str | None = None) -> str:
    """Return the lab seed script that drives the shared Q4OS installer.

    With ``baseline_kernel_version`` the lab (never the shared installer) pins
    ``linux-image-cloud-amd64`` inside the disposable target immediately before
    the installer's own ``apt-get update`` so the signed kernel install resolves
    to an older authenticated Debian version, then verifies it and removes the
    pin so the later in-guest update sees the ordinary archive state. It also
    writes a lab-only GRUB_DEFAULT override naming the baseline kernel's generated
    menuentry id, because GRUB would otherwise boot the newer live generic kernel;
    the in-guest update step removes that override before the update reboot.
    """
    baseline = validate_baseline_kernel_version(baseline_kernel_version)
    if baseline is None:
        run_logged = "run_logged() { echo \"+ $*\"; \"$@\"; }\n"
        post_install = ""
    else:
        run_logged = (
            f"GASLUX_LAB_BASELINE_KERNEL='{baseline}'\n"
            + _LAB_SELECT_BASELINE_GRUB
            + 
            "run_logged() {\n"
            "  echo \"+ $*\"\n"
            f"  if [ \"$*\" = '{_TARGET_APT_UPDATE}' ]; then\n"
            "    mkdir -p /mnt/target/etc/apt/preferences.d\n"
            f"    printf 'Package: {BASELINE_KERNEL_PACKAGE}\\nPin: version %s\\nPin-Priority: 1001\\n' "
            f"\"$GASLUX_LAB_BASELINE_KERNEL\" > '{BASELINE_PIN_PATH}'\n"
            "  fi\n"
            "  \"$@\"\n"
            "}\n"
        )
        post_install = (
            "if [ \"$rc\" -eq 0 ]; then\n"
            "  installed_baseline=\"$(chroot /mnt/target dpkg-query -W -f='${Version}' "
            f"{BASELINE_KERNEL_PACKAGE} 2>/dev/null || echo none)\"\n"
            "  echo \"GASLUX_RECEIPT_INSTALL_BASELINE_PKG=$installed_baseline\"\n"
            f"  if [ ! -f '{BASELINE_PIN_PATH}' ] || "
            "[ \"$installed_baseline\" != \"$GASLUX_LAB_BASELINE_KERNEL\" ]; then\n"
            "    echo 'GASLUX_LAB_BASELINE_ERROR=baseline kernel not installed' >&2\n"
            "    rc=1\n"
            "  elif ! lab_select_baseline_grub; then\n"
            "    echo 'GASLUX_LAB_BASELINE_ERROR=baseline GRUB entry not selected' >&2\n"
            "    rc=1\n"
            "  fi\n"
            "fi\n"
            f"rm -f '{BASELINE_PIN_PATH}'\n"
            f"if [ -e '{BASELINE_PIN_PATH}' ]; then rc=1; fi\n"
        )
    return (
        "#!/bin/bash\nset -Eeuo pipefail\n"
        "export GASLUX_LIB_DIR=/usr/local/lib/libertix\n"
        "mkdir -p \"$GASLUX_LIB_DIR\"\n"
        "cp -rf /mnt/seed/live/* \"$GASLUX_LIB_DIR/\"\n"
        "chmod +x \"$GASLUX_LIB_DIR\"/*.sh \"$GASLUX_LIB_DIR\"/*.py\n"
        "export GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY\n"
        "export GASLUX_Q4OS_SERIAL_CONSOLE=1\n"
        "export GASLUX_Q4OS_SIGNED_CHAIN=true\n"
        "export LIBERTIX_FIRMWARE_MODE=uefi\n"
        "export SECURE_BOOT_ENABLED=false\n"
        f"export RECOVERY_RUN_ID='{run_id}'\n"
        f"export USERNAME='{TEST_USER}'\n"
        f"export COMPUTER_NAME='{TEST_HOSTNAME}'\n"
        f"export PASSWORD_HASH='{password_hash}'\n"
        "export NEW_PART=\"$(blkid -L GASLUX_Q4OS)\"\n"
        "export ESP_PART=\"$(blkid -L ESP)\"\n"
        "export WINDOWS_DISK=\"/dev/$(lsblk -dnro PKNAME \"$ESP_PART\" | head -n1)\"\n"
        + run_logged
        + "find_esp_partition() { printf '%s\\n' \"$ESP_PART\"; }\n"
        "partition_number() { lsblk -dnro PARTN \"$1\"; }\n"
        "source \"$GASLUX_LIB_DIR/gaslux-q4os-install.sh\"\n"
        "set +e\n"
        "( install_q4os_target_and_bootloader_or_die )\n"
        "rc=$?\n"
        "set -e\n"
        + post_install
        + "if [ \"$rc\" -eq 0 ]; then\n"
        "  mkdir -p /mnt/target/usr/local/lib/libertix /mnt/target/usr/local/bin\n"
        "  cp -rf \"$GASLUX_LIB_DIR\"/* /mnt/target/usr/local/lib/libertix/\n"
        "  cp \"$GASLUX_LIB_DIR/gaslux-q4os-install.sh\" /mnt/target/usr/local/bin/gaslux-q4os-install.sh\n"
        "  chmod +x /mnt/target/usr/local/bin/gaslux-q4os-install.sh\n"
        "fi\n"
        "echo \"GASLUX_RECEIPT_INSTALL_RC=$rc\"\n"
        "exit \"$rc\"\n"
    )


def check_baseline_first_boot(baseline_kernel_version: str | None, install: dict, first_boot: dict) -> None:
    """Fail closed unless the installed target actually ran the selected baseline ABI."""
    if baseline_kernel_version is None:
        return
    abi = install.get("BASELINE_ABI")
    if not abi or not abi.startswith(baseline_kernel_version.split("-", 1)[0] + "+"):
        raise LifecycleError(f"Lab baseline GRUB entry was not selected: {install!r}")
    if first_boot.get("KERNEL") != abi:
        raise LifecycleError(f"First boot ran {first_boot.get('KERNEL')!r}, not baseline ABI {abi!r}")


def check_baseline_update(baseline_kernel_version: str | None, install: dict, update: dict) -> None:
    """Fail closed unless the running baseline was upgraded by APT with the override cleared."""
    if baseline_kernel_version is None:
        return
    if install.get("BASELINE_PKG") != baseline_kernel_version:
        raise LifecycleError(f"Lab baseline kernel not installed: {install!r}")
    if update.get("PKG_BEFORE") != baseline_kernel_version:
        raise LifecycleError(f"Installed target did not start at lab baseline: {update!r}")
    if update.get("PKG_AFTER") in (None, "", "none", baseline_kernel_version):
        raise LifecycleError(f"APT did not upgrade the lab baseline kernel: {update!r}")
    if update.get("KERNEL_BEFORE") != install.get("BASELINE_ABI"):
        raise LifecycleError(f"Update did not start from the running baseline ABI: {update!r}")
    expected = update.get("EXPECTED_ABI_AFTER")
    if expected in (None, "", "none", install.get("BASELINE_ABI")):
        raise LifecycleError(f"APT update did not install a new kernel ABI: {update!r}")
    if update.get("OVERRIDE_CLEARED") != "1":
        raise LifecycleError(f"Lab GRUB baseline override was not cleared before reboot: {update!r}")


def check_baseline_post_update(baseline_kernel_version: str | None, update: dict, post: dict) -> None:
    """An installed package is not a booted kernel: require the updated ABI to be running."""
    if baseline_kernel_version is None:
        return
    if post.get("KERNEL") != update.get("EXPECTED_ABI_AFTER"):
        raise LifecycleError(
            f"Post-update boot ran {post.get('KERNEL')!r}, not updated ABI {update.get('EXPECTED_ABI_AFTER')!r}"
        )


CANDIDATE_HEAD_RE = re.compile(r"^[0-9a-f]{40}$")
SB_OBSERVATION_GUEST_PATH = "/root/gaslux-sb-observation.json"
_SB_OBS_BEGIN = "GASLUX_SB_OBSERVATION_BEGIN"
_SB_OBS_END = "GASLUX_SB_OBSERVATION_END"
_SB_OBS_SHA_PREFIX = "GASLUX_SB_OBSERVATION_SHA256="
_BASE64_LINE_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def secure_boot_observation_guest_command(
    *, candidate_sha256: str, media_sha256: str, firmware_config_sha256: str, transaction_id: str
) -> str:
    """Guest command: run the existing observer, then stream its JSON over serial.

    Markers are printed with ``printf '%s_%s'`` so the echoed command line never
    contains a literal marker. The guest output is untrusted; the host checks the
    streamed SHA-256 and then binds the bytes it received.
    """
    for label, value in (
        ("candidate", candidate_sha256),
        ("media", media_sha256),
        ("firmware", firmware_config_sha256),
    ):
        if not re.fullmatch(r"[0-9a-f]{64}", value or ""):
            raise LifecycleError(f"invalid {label} SHA-256 for Secure Boot observation")
    if not re.fullmatch(r"[0-9a-f]{32}", transaction_id or ""):
        raise LifecycleError("invalid transaction id for Secure Boot observation")
    out = SB_OBSERVATION_GUEST_PATH
    return (
        "dmesg -n 1; "
        "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "
        "--no-install-recommends sbsigntool mokutil >/dev/null; "
        f"rm -f {out}; "
        "python3 /usr/local/lib/libertix/gaslux_secure_boot_observer.py observe "
        "--distribution q4os --esp /boot/efi "
        "--shim /boot/efi/EFI/Gaslux-Q4OS/shimx64.efi "
        "--grub /boot/efi/EFI/Gaslux-Q4OS/grubx64.efi "
        "--mok-manager /boot/efi/EFI/Gaslux-Q4OS/mmx64.efi "
        "--kernel \"/boot/vmlinuz-$(uname -r)\" "
        f"--candidate-sha256 {candidate_sha256} --media-sha256 {media_sha256} "
        f"--firmware-config-sha256 {firmware_config_sha256} --transaction-id {transaction_id} "
        f"--output {out}; obs_rc=$?; "
        f"printf '%s_%s\\n' GASLUX_SB_OBSERVATION BEGIN; base64 -w 76 {out}; "
        f"printf '%s_%s\\n' GASLUX_SB_OBSERVATION END; "
        f"echo \"GASLUX_SB_OBSERVATION_SHA256=$(sha256sum {out} | cut -d' ' -f1)\"; "
        "echo \"GASLUX_RECEIPT_SB_OBSERVATION_RC=$obs_rc\""
    )


def extract_guest_observation(serial_text: str) -> bytes:
    """Return the observation bytes streamed by the guest, fail closed on any noise."""
    lines = [line.strip() for line in serial_text.replace("\r", "").splitlines()]
    if lines.count(_SB_OBS_BEGIN) != 1 or lines.count(_SB_OBS_END) != 1:
        raise LifecycleError("guest Secure Boot observation markers missing or repeated")
    begin, end = lines.index(_SB_OBS_BEGIN), lines.index(_SB_OBS_END)
    body = lines[begin + 1 : end]
    if not body or not all(_BASE64_LINE_RE.fullmatch(line) for line in body):
        raise LifecycleError("guest Secure Boot observation stream is empty or corrupted")
    digests = [
        line[len(_SB_OBS_SHA_PREFIX) :]
        for line in lines[end + 1 :]
        if re.fullmatch(re.escape(_SB_OBS_SHA_PREFIX) + r"[0-9a-f]{64}", line)
    ]
    if len(digests) != 1:
        raise LifecycleError("guest Secure Boot observation digest missing")
    try:
        data = base64.b64decode("".join(body), validate=True)
    except binascii.Error as exc:
        raise LifecycleError("guest Secure Boot observation is not valid base64") from exc
    if hashlib.sha256(data).hexdigest() != digests[0]:
        raise LifecycleError("guest Secure Boot observation digest mismatch")
    return data


def export_secure_boot_observation_binding(
    observation_path: Path,
    *,
    candidate_head: str,
    media_sha256: str,
    ovmf_code_sha256: str,
    ovmf_vars_template_sha256: str,
    secure_boot_capable: bool,
    transaction_id: str,
) -> dict:
    """Reuse the lifecycle runner's host-side binding export on the lab observation."""
    import gaslux_vm_lifecycle_runner as runner

    try:
        return runner.secure_boot_observation_host_binding(
            observation_path,
            candidate_head=candidate_head,
            media_sha256=media_sha256,
            firmware="uefi-gpt",
            ovmf_code_sha256=ovmf_code_sha256,
            ovmf_vars_template_sha256=ovmf_vars_template_sha256,
            secure_boot_capable=secure_boot_capable,
            transaction_id=transaction_id,
        )
    except runner.HarnessError as exc:
        raise LifecycleError(f"Secure Boot observation binding refused: {exc}") from exc


def _bind_secure_boot_observation(
    serial_text: str, evidence_dir: Path, identity: dict, *, media_sha256: str, first_boot: dict
) -> dict:
    _parse_receipt(serial_text, "SB_OBSERVATION")
    raw = extract_guest_observation(serial_text)
    observation_path = evidence_dir / "secure-boot-observation.json"
    observation_path.write_bytes(raw)
    binding = export_secure_boot_observation_binding(
        observation_path,
        candidate_head=identity["candidateHead"],
        media_sha256=media_sha256,
        ovmf_code_sha256=identity["ovmfCodeSha256"],
        ovmf_vars_template_sha256=identity["ovmfVarsTemplateSha256"],
        secure_boot_capable=identity["secureBootCapable"],
        transaction_id=identity["transactionId"],
    )
    observation = json.loads(raw.decode("utf-8"))
    if type(observation) is not dict:
        raise LifecycleError("guest Secure Boot observation is not a JSON object")
    measured_sb = observation.get("secureBootEnabled")
    if measured_sb is not (first_boot.get("SECUREBOOT") == "1"):
        raise LifecycleError(
            f"Observer SecureBoot={measured_sb!r} contradicts first-boot efivar {first_boot.get('SECUREBOOT')!r}"
        )
    (evidence_dir / "secure-boot-observation-binding.json").write_text(
        json.dumps(binding, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return {
        "status": "PASS",
        "retrievalBinding": "PASS",
        "candidateHead": identity["candidateHead"],
        "retrieval": "host-read QEMU serial stdout of the phase-2 VM; digest checked before binding",
        "trust": "lab-transaction-id; not a product host_transaction_binding",
        "guestMeasurement": "guest-reported SecureBoot/efivar values; transport is verified, "
        "firmware enforcement is not (see secureBootEnforcement)",
        "binding": binding,
        "admission": probe_secure_boot_admission(observation, binding),
        "observed": {
            key: observation.get(key)
            for key in (
                "firmwareMode", "secureBootEnabled", "setupMode",
                "artifactsVerified", "trustPreserved", "dbRevoked",
            )
        },
    }


def probe_secure_boot_admission(observation: dict, binding: dict) -> dict:
    """Run the production verifier against this run's exported binding.

    The lab has no product plan/state/ack, so the full verifier must refuse the
    report (``owned_image_chain`` absent). Separately, the verifier's own
    host-binding checks are applied to the exported binding with the lab
    transaction as receipt, and its digest is recomputed independently.
    """
    import sys

    if str(ASSETS_LIVE) not in sys.path:
        sys.path.insert(0, str(ASSETS_LIVE))
    import gaslux_secure_boot_compat as compat

    lab_report = {
        "schema": "gaslux-vm-lifecycle-receipt-v1",
        "run_id": binding["transactionId"],
        "secure_boot_observation_binding": binding,
    }
    try:
        compat.verify_observation_evidence(observation, host_report=lab_report)
    except compat.SecureBootObservationError as exc:
        full = f"REJECTED: {exc}"
    else:
        raise LifecycleError("verifier admitted a lab report without a product transaction binding")
    try:
        compat.host_observation_binding(lab_report, {"recovery_run_id": binding["transactionId"]})
    except compat.SecureBootObservationError as exc:
        raise LifecycleError(f"verifier refused the exported binding: {exc}") from exc
    if compat._canonical_sha256(observation) != binding["observationSha256"]:
        raise LifecycleError("verifier digest contradicts the exported observationSha256")
    guest_binding = observation["evidence"]["binding"] if type(observation.get("evidence")) is dict else None
    if type(guest_binding) is not dict or any(
        guest_binding.get(key) != binding[key]
        for key in ("candidateSha256", "mediaSha256", "firmwareConfigurationSha256", "transactionId")
    ):
        raise LifecycleError("observation binding tuple contradicts the exported binding")
    if observation.get("firmwareMode") not in ("unknown", binding["firmwareMode"]):
        raise LifecycleError("observation firmware mode contradicts the host-launched firmware")
    if observation.get("secureBootEnabled") is True and not binding["secureBootCapable"]:
        raise LifecycleError("observation reports Secure Boot on a non-secboot host launch")
    return {"fullVerifier": full, "bindingChecks": "PASS"}


CONTROL_DISK_PCI_SLOT = 6
# OVMF PlatformBmPrintScLib prints one line per boot-option event on the console:
#   BdsDxe: loading Boot0001 "desc" from <path>
#   BdsDxe: starting Boot0001 "desc" from <path>
#   BdsDxe: failed to load Boot0001 "desc" from <path>: <status>[ -- rejected probably by Secure Boot]
# The suffix is appended only for EFI_SECURITY_VIOLATION, or EFI_ACCESS_DENIED on load,
# i.e. the image-verification refusal statuses.
_BDS_EVENT_RE = re.compile(
    r"BdsDxe: (?P<event>loading|starting|failed to load|failed to start) "
    r"(?P<option>Boot[0-9A-Fa-f]{4}) \"[^\"\r\n]*\" from (?P<path>[^\r\n]+?)"
    r"(?:: (?P<status>[A-Za-z ]+?)(?P<sb> -- rejected probably by Secure Boot)?)?\r?$",
    re.MULTILINE,
)
_SB_REFUSAL_STATUSES = ("Security Violation", "Access Denied")


def tamper_efi_binary(data: bytes) -> bytes:
    """Flip one byte in the middle of a signed PE image (inside its hashed sections)."""
    if len(data) < 4096 or data[:2] != b"MZ":
        raise LifecycleError("control EFI binary is not a PE image")
    mid = len(data) // 2
    return data[:mid] + bytes([data[mid] ^ 0xFF]) + data[mid + 1 :]


def control_disk_attempts(serial_text: str) -> list[dict]:
    """Pair each firmware 'loading' event for the control-disk slot with its outcome.

    An attempt's outcome is the next event for the same boot option and path:
    'started', 'refused-by-secure-boot' (explicit firmware verification refusal),
    'failed' (any other load/start error) or 'incomplete' (no outcome logged).
    """
    slot = f"Pci(0x{CONTROL_DISK_PCI_SLOT:X},0x0)".casefold()
    attempts: list[dict] = []
    open_attempt: dict | None = None
    for m in _BDS_EVENT_RE.finditer(serial_text):
        path = m.group("path").strip()
        if slot not in path.casefold():
            continue
        event, option = m.group("event"), m.group("option").upper()
        if event == "loading":
            open_attempt = {"option": option, "path": path, "outcome": "incomplete", "status": None}
            attempts.append(open_attempt)
            continue
        last = attempts[-1] if attempts else None
        if (
            event == "failed to start" and open_attempt is None and last is not None
            and last["outcome"] == "started" and last["option"] == option and last["path"] == path
        ):
            # The image passed LoadImage verification and ran; its own exit status is recorded only.
            last["startStatus"] = (m.group("status") or "").strip() or None
            continue
        if open_attempt is None or open_attempt["option"] != option or open_attempt["path"] != path:
            # An outcome without its own loading event is not tied to an attempt.
            attempts.append({"option": option, "path": path, "outcome": "untied", "status": m.group("status")})
            open_attempt = None
            continue
        status = (m.group("status") or "").strip() or None
        open_attempt["status"] = status
        if event == "starting":
            open_attempt["outcome"] = "started"
        elif event == "failed to load" and m.group("sb") and status in _SB_REFUSAL_STATUSES:
            open_attempt["outcome"] = "refused-by-secure-boot"
        else:
            open_attempt["outcome"] = "failed"
        open_attempt = None
    return attempts


def _single_outcome(attempts: list[dict], outcome: str) -> bool:
    return len(attempts) >= 1 and all(a["outcome"] == outcome for a in attempts)


def classify_enforcement_control(
    *, positive_serial: str, negative_serial: str, disabled_serial: str
) -> dict:
    """Host-side reading of firmware boot-manager output for three control boots.

    positive: untampered signed loader, Secure Boot VARS  -> every attempt started.
    negative: one-byte tampered loader, same Secure Boot VARS -> every attempt
              refused with the firmware's explicit Secure Boot refusal, never started.
    disabled: the same tampered bytes, same OVMF code, VARS without enrolled keys
              (Secure Boot off) -> every attempt started, so the negative refusal is
              attributable to signature verification, not to a corrupt or unreadable image.
    Any other pattern (timeouts, untied events, other errors) leaves enforcement UNVERIFIED.
    """
    attempts = {
        "positive": control_disk_attempts(positive_serial),
        "negative": control_disk_attempts(negative_serial),
        "disabled": control_disk_attempts(disabled_serial),
    }
    verdict = {
        "positiveControl": "PASS" if _single_outcome(attempts["positive"], "started") else "FAIL",
        "negativeControl": (
            "PASS" if _single_outcome(attempts["negative"], "refused-by-secure-boot") else "FAIL"
        ),
        "secureBootDisabledControl": (
            "PASS" if _single_outcome(attempts["disabled"], "started") else "FAIL"
        ),
    }
    verified = all(v == "PASS" for v in verdict.values())
    return {
        **verdict,
        "attempts": attempts,
        "enforcement": "VERIFIED-BY-HOST-NEGATIVE-CONTROL" if verified else "UNVERIFIED",
    }


def _read_iso_efi_loader(iso_path: Path, work: Path) -> bytes:
    mnt = work / "iso-efi-mnt"
    mnt.mkdir(parents=True, exist_ok=True)
    _run(["sudo", "mount", "-o", "loop,ro,nosuid,nodev,noexec", str(iso_path), str(mnt)])
    try:
        loaders = [
            p for p in mnt.rglob("*")
            if p.is_file() and p.relative_to(mnt).as_posix().casefold() == "efi/boot/bootx64.efi"
        ]
        if len(loaders) != 1:
            raise LifecycleError(f"expected one EFI/BOOT/BOOTX64.EFI on the verified ISO, found {len(loaders)}")
        return loaders[0].read_bytes()
    finally:
        _run(["sudo", "umount", str(mnt)])


def run_enforcement_control(
    *, iso_path: Path, work: Path, evidence_dir: Path, ovmf_code: Path, vars_image: Path,
    disabled_vars_template: Path, accel: str, cpu: str, timeout_s: float,
) -> dict:
    """Boot the verified ISO's signed loader untampered and tampered on copies of the
    exact Secure Boot VARS image phase 2 is about to use, and the tampered loader on
    key-less VARS (Secure Boot off) with the same OVMF code; classify firmware output."""
    loader = _read_iso_efi_loader(iso_path, work)
    tampered = tamper_efi_binary(loader)
    controls = {
        "positive": (loader, vars_image),
        "negative": (tampered, vars_image),
        "disabled": (tampered, disabled_vars_template),
    }
    serial: dict[str, str] = {}
    for name, (payload, vars_source) in controls.items():
        efi = work / f"control-{name}.efi"
        efi.write_bytes(payload)
        img = work / f"control-{name}.img"
        _run(["truncate", "-s", "64M", str(img)])
        _run(["mkfs.vfat", "-F", "32", str(img)], capture=True)
        _run(["mmd", "-i", str(img), "::/EFI", "::/EFI/BOOT"])
        _run(["mcopy", "-i", str(img), str(efi), "::/EFI/BOOT/BOOTX64.EFI"])
        vars_copy = work / f"control-{name}-vars.fd"
        shutil.copy2(vars_source, vars_copy)
        log = evidence_dir / f"secure-boot-control-{name}.serial.log"
        console = SerialConsole(
            [
                "qemu-system-x86_64", "-machine", "q35", "-accel", accel, "-cpu", cpu,
                "-m", "1024", "-display", "none", "-monitor", "none", "-no-reboot",
                "-nic", "none",
                "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
                "-drive", f"if=pflash,format=raw,file={vars_copy}",
                "-drive", f"if=none,id=ctl,file={img},format=raw,readonly=on",
                "-device", f"virtio-blk-pci,drive=ctl,bootindex=1,addr=0x{CONTROL_DISK_PCI_SLOT:x}",
                "-serial", "stdio",
            ],
            log,
        )
        try:
            # The verdict line is awaited; absence of it within the bound is not success.
            console.read_until(
                [b"rejected probably by Secure Boot", b"BdsDxe: starting Boot", b"BdsDxe: failed to"],
                timeout_s=timeout_s,
            )
            # Bounded grace period so a refusal is not mistaken for a later start (or vice versa).
            try:
                console.read_until([b"\x00never\x00"], timeout_s=8)
            except LifecycleError:
                pass
        except LifecycleError:
            pass
        finally:
            console.close()
        serial[name] = log.read_text(errors="replace")
    result = classify_enforcement_control(
        positive_serial=serial["positive"],
        negative_serial=serial["negative"],
        disabled_serial=serial["disabled"],
    )
    result.update(
        {
            "loaderSource": "EFI/BOOT/BOOTX64.EFI of the SHA-256-verified ISO",
            "loaderSha256": hashlib.sha256(loader).hexdigest(),
            "tamperedSha256": hashlib.sha256(tampered).hexdigest(),
            "varsImageSha256": _sha256_file(vars_image),
            "disabledVarsTemplateSha256": _sha256_file(disabled_vars_template),
            "ovmfCodeSha256": _sha256_file(ovmf_code),
        }
    )
    return result


def _discover_q4os_boot(iso_path: Path, work: Path) -> tuple[str, str]:
    mnt = work / "iso-mnt"
    mnt.mkdir(parents=True, exist_ok=True)
    _run(["sudo", "mount", "-o", "loop,ro,nosuid,nodev,noexec", str(iso_path), str(mnt)])
    try:
        kernels = sorted(p.name for p in (mnt / "live").glob("vmlinuz-*") if p.is_file())
        if len(kernels) != 1:
            raise SystemExit(f"Expected one Q4OS kernel, found {kernels}")
        suffix = kernels[0][len("vmlinuz") :]
        return f"live/{kernels[0]}", f"live/initrd.img{suffix}"
    finally:
        _run(["sudo", "umount", str(mnt)])


def _create_target_and_seed(
    work: Path,
    kernel_path: str,
    initrd_path: str,
    password_hash: str,
    baseline_kernel_version: str | None = None,
) -> dict:
    raw_disk = work / "target.raw"
    qcow2 = work / "target.qcow2"
    _run(["truncate", "-s", str(26 * 1024**3), str(raw_disk)])
    _run(
        [
            "sgdisk", "--zap-all",
            "--new=1:2048:+256M", "--typecode=1:EF00", "--change-name=1:ESP",
            "--new=2:526336:+1G", "--typecode=2:0700", "--change-name=2:Windows",
            "--new=3:2623488:+64M", "--typecode=3:0700", "--change-name=3:WinRE",
            "--new=4:2754560:+22G", "--typecode=4:8300", "--change-name=4:GASLUX_Q4OS",
            str(raw_disk),
        ]
    )
    loop_dev = _run(["sudo", "losetup", "-fP", "--show", str(raw_disk)], capture=True).stdout.strip()
    try:
        _run(["sudo", "udevadm", "settle"])
        p1, p2, p3, p4 = f"{loop_dev}p1", f"{loop_dev}p2", f"{loop_dev}p3", f"{loop_dev}p4"
        _run(["sudo", "mkfs.vfat", "-F", "32", "-n", "ESP", p1])
        _run(["sudo", "mkfs.ntfs", "-F", "-Q", "-L", "Windows", p2])
        _run(["sudo", "mkfs.ntfs", "-F", "-Q", "-L", "WinRE", p3])
        _run(["sudo", "mkfs.ext4", "-F", "-L", "GASLUX_Q4OS", p4])
        root_uuid = _run(["sudo", "blkid", "-s", "UUID", "-o", "value", p4], capture=True).stdout.strip().lower()
        mnt = work / "mnt"
        mnt.mkdir(parents=True, exist_ok=True)
        _run(["sudo", "mount", p1, str(mnt)])
        try:
            _run(["sudo", "mkdir", "-p", str(mnt / "EFI/Microsoft/Boot"), str(mnt / "EFI/BOOT")])
            _run(["sudo", "bash", "-c", f"printf 'MZ_SYNTHETIC_BOOTMGFW' > '{mnt}/EFI/Microsoft/Boot/bootmgfw.efi'"])
            _run(["sudo", "bash", "-c", f"printf 'MZ_SYNTHETIC_FALLBACK' > '{mnt}/EFI/BOOT/BOOTX64.EFI'"])
            _run(["sudo", "bash", "-c", f"printf 'SYNTHETIC_BCD' > '{mnt}/EFI/Microsoft/Boot/BCD'"])
            bm_sha = _sha256_file(mnt / "EFI/Microsoft/Boot/bootmgfw.efi")
            fb_sha = _sha256_file(mnt / "EFI/BOOT/BOOTX64.EFI")
            bcd_sha = _sha256_file(mnt / "EFI/Microsoft/Boot/BCD")
        finally:
            _run(["sudo", "umount", str(mnt)])
        _run(["sudo", "mount", "-t", "ntfs-3g", p2, str(mnt)])
        try:
            _run(["sudo", "mkdir", "-p", str(mnt / "Windows/System32/config")])
            _run(["sudo", "bash", "-c", f"printf 'GASLUX_SYNTHETIC_SYSTEM_HIVE_V1' > '{mnt}/Windows/System32/config/SYSTEM'"])
            sys_sha = _sha256_file(mnt / "Windows/System32/config/SYSTEM")
        finally:
            _run(["sudo", "umount", str(mnt)])
        _run(["sudo", "mount", "-t", "ntfs-3g", p3, str(mnt)])
        try:
            _run(["sudo", "mkdir", "-p", str(mnt / "Recovery/WindowsRE")])
            _run(["sudo", "bash", "-c", f"printf 'GASLUX_SYNTHETIC_WINRE_WIM_V1' > '{mnt}/Recovery/WindowsRE/winre.wim'"])
            winre_sha = _sha256_file(mnt / "Recovery/WindowsRE/winre.wim")
        finally:
            _run(["sudo", "umount", str(mnt)])
    finally:
        _run(["sudo", "losetup", "-d", loop_dev])
    _run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", str(raw_disk), str(qcow2)])
    raw_disk.unlink()

    run_id = "q4os-tx-" + "e6" * 12
    seed_img = work / "seed.img"
    _run(["truncate", "-s", "32M", str(seed_img)])
    _run(["mkfs.vfat", "-F", "32", "-n", "GASLUXSEED", str(seed_img)])
    _run(["mmd", "-i", str(seed_img), "::/live", "::/scripts"])
    for item in sorted(ASSETS_LIVE.iterdir()):
        if item.is_file():
            _run(["mcopy", "-i", str(seed_img), str(item), f"::/live/{item.name}"])
    p1_script = work / "phase1-install.sh"
    p1_script.write_text(
        _phase1_install_script(run_id, password_hash, baseline_kernel_version),
        encoding="utf-8",
    )
    _run(["mcopy", "-i", str(seed_img), str(p1_script), "::/scripts/phase1-install.sh"])

    grub_cfg = work / "grub.cfg"
    grub_cfg.write_text(
        "serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1\n"
        "terminal_input serial\nterminal_output serial\nset timeout=0\nset default=0\n"
        "menuentry 'Gaslux Q4OS Lab' {\n  insmod iso9660\n  insmod part_gpt\n  insmod search_fs_file\n"
        f"  search --no-floppy --file --set=source /{kernel_path}\n"
        f"  linux ($source)/{kernel_path} boot=live components console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service\n"
        f"  initrd ($source)/{initrd_path}\n}}\n",
        encoding="utf-8",
    )
    boot_efi = work / "BOOTX64.EFI"
    _run(["grub-mkstandalone", "--format=x86_64-efi", f"--output={boot_efi}", f"boot/grub/grub.cfg={grub_cfg}"])
    efi_disk = work / "efi-disk.img"
    efi_part = work / "efi-part.img"
    _run(["truncate", "-s", "256M", str(efi_disk)])
    _run(["sgdisk", "--zap-all", "--new=1:2048:+128M", "--typecode=1:EF00", str(efi_disk)])
    _run(["truncate", "-s", "128M", str(efi_part)])
    _run(["mkfs.vfat", "-F", "32", "-n", "GASLUXLAB", str(efi_part)])
    _run(["mmd", "-i", str(efi_part), "::/EFI", "::/EFI/BOOT"])
    _run(["mcopy", "-i", str(efi_part), str(boot_efi), "::/EFI/BOOT/BOOTX64.EFI"])
    _run(["dd", f"if={efi_part}", f"of={efi_disk}", "bs=512", "seek=2048", "conv=notrunc", "status=none"])

    return {
        "qcow2": qcow2,
        "seed": seed_img,
        "efi": efi_disk,
        "run_id": run_id,
        "root_uuid": root_uuid,
        "bm_sha": bm_sha,
        "fb_sha": fb_sha,
        "bcd_sha": bcd_sha,
        "sys_sha": sys_sha,
        "winre_sha": winre_sha,
    }


def run_lifecycle(
    iso_path: Path,
    expected_sha256: str,
    evidence_dir: Path,
    baseline_kernel_version: str | None = None,
    secure_boot_observation_candidate: str | None = None,
    ovmf_dir: Path | None = None,
    ovmf_provenance: str | None = None,
) -> dict:
    baseline_kernel_version = validate_baseline_kernel_version(baseline_kernel_version)
    if secure_boot_observation_candidate is not None and not CANDIDATE_HEAD_RE.fullmatch(
        secure_boot_observation_candidate
    ):
        raise LifecycleError("Secure Boot observation needs a 40-hex candidate HEAD")
    actual_sha = _sha256_file(iso_path)
    if actual_sha != expected_sha256 or iso_path.stat().st_size != Q4OS_PINNED_SIZE_BYTES:
        raise SystemExit(f"Q4OS ISO mismatch: {actual_sha} / {iso_path.stat().st_size}")
    ovmf_code, ovmf_vars = _find_ovmf(ovmf_dir)
    secure_vars = _find_secure_vars(ovmf_dir)
    sb_observation: dict | None = None
    if secure_boot_observation_candidate is not None:
        import gaslux_vm_lifecycle_runner as runner

        # Host-owned run identity: the OVMF code and Secure Boot VARS template
        # phase 2 launches, the verified ISO and a fresh lab transaction id.
        sb_ovmf_code_sha = _sha256_file(ovmf_code)
        sb_vars_template_sha = _sha256_file(secure_vars)
        sb_observation = {
            "candidateHead": secure_boot_observation_candidate,
            "transactionId": secrets.token_hex(16),
            "ovmfCodeSha256": sb_ovmf_code_sha,
            "ovmfVarsTemplateSha256": sb_vars_template_sha,
            "secureBootCapable": "secboot" in ovmf_code.name.lower(),
            "candidateSha256": runner.secure_boot_candidate_sha256(secure_boot_observation_candidate),
            "firmwareConfigurationSha256": runner.secure_boot_firmware_configuration_sha256(
                "uefi-gpt", sb_ovmf_code_sha, sb_vars_template_sha
            ),
        }
    kvm_ok = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = "kvm" if kvm_ok else "tcg,thread=multi"
    cpu = "host" if kvm_ok else "max"
    work = Path(tempfile.mkdtemp(prefix="gaslux-q4os-lifecycle-"))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    results: dict = {
        "distributionId": "q4os",
        "isoSha256": actual_sha,
        "kvmAccelerated": kvm_ok,
        "labBaselineKernelVersion": baseline_kernel_version,
        # Receipt of the exact firmware images every phase and control used.
        "firmware": {
            "source": "pinned-lab" if ovmf_dir is not None else "runner-system",
            "provenance": ovmf_provenance,
            "ovmfCode": ovmf_code.name,
            "ovmfCodeSha256": _sha256_file(ovmf_code),
            "ovmfVarsTemplate": ovmf_vars.name,
            "ovmfVarsTemplateSha256": _sha256_file(ovmf_vars),
            "secureVarsTemplate": secure_vars.name,
            "secureVarsTemplateSha256": _sha256_file(secure_vars),
        },
        "phases": {},
    }
    try:
        nvram = work / "nvram-install.fd"
        shutil.copy2(ovmf_vars, nvram)
        nvram_secure = work / "nvram-secure.fd"
        shutil.copy2(secure_vars, nvram_secure)
        k, i = _discover_q4os_boot(iso_path, work)
        info = _create_target_and_seed(
            work, k, i, _crypt_sha512(TEST_PASSWORD_PLAIN), baseline_kernel_version
        )

        p1_cmd = [
            "qemu-system-x86_64", "-machine", "q35", "-accel", accel, "-cpu", cpu,
            "-smp", "4" if kvm_ok else "2", "-m", "4096", "-display", "none", "-monitor", "none", "-no-reboot",
            "-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive", f"if=pflash,format=raw,file={nvram}",
            "-drive", f"if=none,id=targetdisk,file={info['qcow2']},format=qcow2",
            "-device", "virtio-blk-pci,drive=targetdisk,bootindex=3",
            "-drive", f"if=none,id=liveefi,file={info['efi']},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=liveefi,bootindex=1",
            "-drive", f"if=none,id=labiso,file={iso_path},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=labiso,bootindex=2",
            "-drive", f"if=none,id=seeddisk,file={info['seed']},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=seeddisk",
            "-serial", "stdio",
        ]
        p1_log = evidence_dir / "phase1-install.serial.log"
        c1 = SerialConsole(p1_cmd, p1_log)
        try:
            c1.read_until([b"login:"], timeout_s=360 if kvm_ok else 600)
            c1.sendline("user")
            c1.read_until([b"$ ", b"# ", b"Password:"], timeout_s=30)
            c1.sendline("sudo -i")
            c1.read_until([b"# "], timeout_s=30)
            c1.clear_buf()
            c1.sendline("mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed && bash /mnt/seed/scripts/phase1-install.sh")
            c1.read_until(
                [b"\nGASLUX_RECEIPT_INSTALL_RC=0", b"\nGASLUX_RECEIPT_INSTALL_RC=1"],
                timeout_s=900,
            )
            time.sleep(1)
            time.sleep(1)
            c1.sendline("sync && poweroff")
            c1.wait_exit(timeout_s=120)
        finally:
            c1.close()
        install_receipt = _parse_receipt(p1_log.read_text(errors="replace"), "INSTALL")
        results["phases"]["install"] = {
            "status": "PASS",
            "baselinePkg": install_receipt.get("BASELINE_PKG"),
            "baselineAbi": install_receipt.get("BASELINE_ABI"),
        }

        # Carry the installed shim boot entry from the install NVRAM into the
        # Secure Boot variable template so phase 2 boots the target's own entry.
        boot_vars_json = work / "install-boot-vars.json"
        boot_vars_only = work / "install-boot-vars-only.json"
        _run(["virt-fw-vars", "--input", str(nvram), "--output-json", str(boot_vars_json)])
        dumped = json.loads(boot_vars_json.read_text(encoding="utf-8"))
        boot_vars_only.write_text(
            json.dumps(
                {
                    "version": 2,
                    "variables": [
                        var
                        for var in dumped.get("variables", [])
                        if var.get("name") == "BootOrder"
                        or re.fullmatch(r"Boot[0-9A-Fa-f]{4}", str(var.get("name", "")))
                    ],
                }
            ),
            encoding="utf-8",
        )
        _run([
            "virt-fw-vars",
            "--input", str(nvram_secure),
            "--set-json", str(boot_vars_only),
            "--output", str(nvram_secure),
        ])
        if sb_observation is not None:
            try:
                results["secureBootEnforcement"] = run_enforcement_control(
                    iso_path=iso_path, work=work, evidence_dir=evidence_dir, ovmf_code=ovmf_code,
                    vars_image=nvram_secure, disabled_vars_template=ovmf_vars,
                    accel=accel, cpu=cpu, timeout_s=90 if kvm_ok else 240,
                )
            except (LifecycleError, subprocess.CalledProcessError, OSError) as exc:
                results["secureBootEnforcement"] = {"enforcement": "UNVERIFIED", "error": str(exc)}

        # Phase 2 & 3: installed signed chain under Secure Boot, signed update, rollback.
        p2_cmd = [
            "qemu-system-x86_64", "-machine", "q35", "-accel", accel, "-cpu", cpu,
            "-smp", "4" if kvm_ok else "2", "-m", "4096", "-display", "none", "-monitor", "none", "-no-reboot",
            "-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive", f"if=pflash,format=raw,file={nvram_secure}",
            "-drive", f"if=none,id=targetdisk,file={info['qcow2']},format=qcow2",
            "-device", "virtio-blk-pci,drive=targetdisk,bootindex=1",
            "-serial", "stdio",
        ]
        p2_log = evidence_dir / "phase2-boot-rollback.serial.log"
        c2 = SerialConsole(p2_cmd, p2_log)
        try:
            c2.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c2.sendline(TEST_USER)
            c2.read_until([b"Password:"], timeout_s=30)
            c2.sendline(TEST_PASSWORD_PLAIN)
            c2.read_until([b"$ ", b"# "], timeout_s=30)
            c2.sendline("sudo -i")
            c2.read_until([b"password", b"# "], timeout_s=30)
            c2.sendline(TEST_PASSWORD_PLAIN)
            c2.read_until([b"# "], timeout_s=30)
            c2.clear_buf()
            c2.sendline(
                "sb=$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c); "
                "sm=$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c); "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_OS_ID=$(awk -F= '$1==\"ID\"{gsub(/\"/,\"\",$2);print $2}' /etc/os-release)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_UUID=$(findmnt -n -o UUID /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_KERNEL=$(uname -r)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_SECUREBOOT=$(echo $sb)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_SETUPMODE=$(echo $sm)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_LOCKDOWN=$(cat /sys/kernel/security/lockdown 2>/dev/null || echo unavailable)\"; "
                "test -f /boot/efi/EFI/Gaslux-Q4OS/shimx64.efi && test -f /boot/efi/EFI/Gaslux-Q4OS/grubx64.efi && "
                "dpkg-query -W -f='${Status}' shim-signed grub-efi-amd64-signed linux-image-cloud-amd64 | grep -q 'install ok installed' && "
                "echo GASLUX_RECEIPT_FIRST_BOOT_RC=0"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_FIRST_BOOT_RC=0"], timeout_s=60)
            if sb_observation is not None:
                c2.clear_buf()
                c2.sendline(
                    secure_boot_observation_guest_command(
                        candidate_sha256=sb_observation["candidateSha256"],
                        media_sha256=actual_sha,
                        firmware_config_sha256=sb_observation["firmwareConfigurationSha256"],
                        transaction_id=sb_observation["transactionId"],
                    )
                )
                c2.read_until(
                    [b"\nGASLUX_RECEIPT_SB_OBSERVATION_RC="], timeout_s=420
                )
                time.sleep(1)
            c2.clear_buf()
            c2.sendline(
                "pkg_before=$(dpkg-query -W -f='${Version}' linux-image-cloud-amd64 2>/dev/null || echo none); "
                "shim_before=$(dpkg-query -W -f='${Version}' shim-signed 2>/dev/null || echo none); "
                "kernel_before=$(uname -r); "
                f"rm -f {BASELINE_GRUB_OVERRIDE}; "
                "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade "
                "linux-image-cloud-amd64 shim-signed grub-efi-amd64-signed; "
                "update-grub >/dev/null 2>&1 && "
                f"[ ! -e {BASELINE_GRUB_OVERRIDE} ] && ! grep -qE 'set default=\".*gnulinux-' /boot/grub/grub.cfg "
                "&& cleared=1 || cleared=0; "
                "abi_after=$(dpkg-query -W -f='${Depends}' linux-image-cloud-amd64 2>/dev/null "
                "| grep -oE 'linux-image-[^ ,(|]+' | head -n1 | sed 's/^linux-image-//'); "
                "[ -n \"$abi_after\" ] && [ -f \"/boot/vmlinuz-$abi_after\" ] || abi_after=none; "
                "pkg_after=$(dpkg-query -W -f='${Version}' linux-image-cloud-amd64 2>/dev/null || echo none); "
                "shim_after=$(dpkg-query -W -f='${Version}' shim-signed 2>/dev/null || echo none); "
                "kernel_after=$(ls -1 /boot/vmlinuz-* | sort -V | tail -n1 | sed 's|.*/vmlinuz-||'); "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_BEFORE=$pkg_before\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_AFTER=$pkg_after\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_SHIM_BEFORE=$shim_before\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_SHIM_AFTER=$shim_after\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_KERNEL_BEFORE=$kernel_before\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_KERNEL_AFTER=$kernel_after\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_EXPECTED_ABI_AFTER=$abi_after\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_OVERRIDE_CLEARED=$cleared\"; "
                "echo GASLUX_RECEIPT_UPDATE_RC=0"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_UPDATE_RC=0"], timeout_s=420)
            time.sleep(1)
            c2.sendline("sync && poweroff")
            c2.wait_exit(timeout_s=120)
        finally:
            c2.close()
        p2_txt = p2_log.read_text(errors="replace")
        first_boot = _parse_receipt(p2_txt, "FIRST_BOOT")
        upd = _parse_receipt(p2_txt, "UPDATE")
        if first_boot.get("SECUREBOOT") != "1" or first_boot.get("SETUPMODE") != "0":
            raise LifecycleError(f"Installed Q4OS did not boot with Secure Boot enforced: {first_boot!r}")
        if first_boot.get("OS_ID") != "debian":
            raise LifecycleError(f"Installed Q4OS OS_ID mismatch: {first_boot.get('OS_ID')!r}")
        if sb_observation is not None:
            try:
                results["secureBootObservation"] = _bind_secure_boot_observation(
                    p2_txt, evidence_dir, sb_observation, media_sha256=actual_sha, first_boot=first_boot
                )
            except LifecycleError as exc:
                results["secureBootObservation"] = {"status": "FAIL", "error": str(exc)}
        if (
            upd.get("PKG_BEFORE") == upd.get("PKG_AFTER")
            and upd.get("SHIM_BEFORE") == upd.get("SHIM_AFTER")
            and upd.get("KERNEL_BEFORE") == upd.get("KERNEL_AFTER")
        ):
            raise LifecycleError(f"No signed boot/kernel package update occurred: {upd!r}")
        upd_pkg_name = "linux-image-cloud-amd64"
        check_baseline_first_boot(baseline_kernel_version, install_receipt, first_boot)
        check_baseline_update(baseline_kernel_version, install_receipt, upd)
        results["phases"]["firstBoot"] = {
            "status": "PASS",
            "bootId": first_boot.get("BOOT_ID"),
            "kernel": first_boot.get("KERNEL"),
            "secureBoot": first_boot.get("SECUREBOOT"),
            "setupMode": first_boot.get("SETUPMODE"),
            "lockdown": first_boot.get("LOCKDOWN"),
        }
        if baseline_kernel_version is not None:
            # Gated by check_baseline_first_boot: the exact selected baseline ABI ran.
            results["phases"]["firstBoot"]["ranBaselineKernel"] = True
            results["phases"]["firstBoot"]["baselineGrubEntry"] = install_receipt.get("BASELINE_GRUB_ENTRY")
        results["phases"]["update"] = {
            "status": "PASS",
            "pkgName": upd_pkg_name,
            "pkgBefore": upd.get("PKG_BEFORE"),
            "pkgAfter": upd.get("PKG_AFTER"),
            "shimBefore": upd.get("SHIM_BEFORE"),
            "shimAfter": upd.get("SHIM_AFTER"),
            "kernelBefore": upd.get("KERNEL_BEFORE"),
            "kernelAfter": upd.get("KERNEL_AFTER"),
            "expectedAbiAfter": upd.get("EXPECTED_ABI_AFTER"),
            "grubOverrideCleared": upd.get("OVERRIDE_CLEARED"),
        }

        # Phase 3: Post-update reboot persistence + owned rollback
        p3_log = evidence_dir / "phase3-reboot-rollback.serial.log"
        c3 = SerialConsole(p2_cmd, p3_log)
        try:
            c3.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c3.sendline(TEST_USER)
            c3.read_until([b"Password:"], timeout_s=30)
            c3.sendline(TEST_PASSWORD_PLAIN)
            c3.read_until([b"$ ", b"# "], timeout_s=30)
            c3.sendline("sudo -i")
            c3.read_until([b"password", b"# "], timeout_s=30)
            c3.sendline(TEST_PASSWORD_PLAIN)
            c3.read_until([b"# "], timeout_s=30)
            c3.clear_buf()
            c3.sendline(
                "sb=$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c); "
                "sm=$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c); "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_PKG=$(dpkg-query -W -f='${Version}' linux-image-cloud-amd64 2>/dev/null || echo none)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_KERNEL=$(uname -r)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_SECUREBOOT=$(echo $sb)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_SETUPMODE=$(echo $sm)\"; "
                "echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"
            )
            c3.read_until([b"\nGASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"], timeout_s=60)
            c3.clear_buf()
            c3.sendline(
                "ln -sfn / /mnt/target; "
                f"RECOVERY_RUN_ID='{info['run_id']}' GASLUX_LIB_DIR=/usr/local/lib/libertix "
                "bash -c 'run_logged(){ \"$@\"; }; source /usr/local/bin/gaslux-q4os-install.sh; "
                f"rollback_q4os_efi_or_die \"{info['run_id']}\"'; "
                "echo GASLUX_RECEIPT_ROLLBACK_RC=$?"
            )
            c3.read_until(
                [b"\nGASLUX_RECEIPT_ROLLBACK_RC=0", b"\nGASLUX_RECEIPT_ROLLBACK_RC=1"],
                timeout_s=120,
            )
            time.sleep(1)
            time.sleep(1)
            c3.sendline("sync && poweroff")
            c3.wait_exit(timeout_s=120)
        finally:
            c3.close()
        p3_txt = p3_log.read_text(errors="replace")
        post = _parse_receipt(p3_txt, "POST_UPDATE_REBOOT")
        if post.get("BOOT_ID") == first_boot.get("BOOT_ID"):
            raise LifecycleError("BOOT_ID did not change across post-update reboot")
        if post.get("SECUREBOOT") != "1" or post.get("SETUPMODE") != "0":
            raise LifecycleError(f"Post-update Q4OS boot lost Secure Boot enforcement: {post!r}")
        if post.get("KERNEL") != upd.get("KERNEL_AFTER"):
            raise LifecycleError(
                f"Post-update kernel {post.get('KERNEL')!r} != updated kernel {upd.get('KERNEL_AFTER')!r}"
            )
        check_baseline_post_update(baseline_kernel_version, upd, post)
        if post.get("PKG") != upd.get("PKG_AFTER"):
            raise LifecycleError(
                f"Updated package {upd_pkg_name} did not persist across reboot: expected {upd.get('PKG_AFTER')!r}, got {post.get('PKG')!r}"
            )
        _parse_receipt(p3_txt, "ROLLBACK")
        results["phases"]["postUpdateReboot"] = {
            "status": "PASS",
            "bootId": post.get("BOOT_ID"),
            "kernel": post.get("KERNEL"),
            "secureBoot": post.get("SECUREBOOT"),
            "setupMode": post.get("SETUPMODE"),
            "pkgName": upd_pkg_name,
            "pkgVersion": post.get("PKG"),
        }
        results["phases"]["rollback"] = {"status": "PASS"}

        # Host-verify Windows + shared fallback intact and Gaslux-Q4OS removed.
        raw_v = work / "verify.raw"
        _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(info["qcow2"]), str(raw_v)])
        loop_dev = _run(["sudo", "losetup", "-fP", "--show", str(raw_v)], capture=True).stdout.strip()
        try:
            _run(["sudo", "udevadm", "settle"])
            mnt = work / "vmnt"
            mnt.mkdir(parents=True, exist_ok=True)
            _run(["sudo", "mount", "-o", "ro", f"{loop_dev}p1", str(mnt)])
            try:
                assert _sha256_file(mnt / "EFI/Microsoft/Boot/bootmgfw.efi") == info["bm_sha"]
                assert _sha256_file(mnt / "EFI/BOOT/BOOTX64.EFI") == info["fb_sha"]
                assert _sha256_file(mnt / "EFI/Microsoft/Boot/BCD") == info["bcd_sha"]
                assert not (mnt / "EFI/Gaslux-Q4OS").exists()
            finally:
                _run(["sudo", "umount", str(mnt)])
        finally:
            _run(["sudo", "losetup", "-d", loop_dev])
            raw_v.unlink(missing_ok=True)
        results["hostWindowsBaseline"] = {"bootmgfw": True, "sharedFallback": True, "bcd": True, "efiDirRemoved": True}
        if sb_observation is not None and results["secureBootObservation"].get("status") != "PASS":
            raise LifecycleError(
                f"Secure Boot observation binding failed: {results['secureBootObservation'].get('error')}"
            )
        results["status"] = "PASS"
    except Exception as exc:
        results["status"] = "FAIL"
        results["error"] = str(exc)
        raise
    finally:
        (evidence_dir / "lifecycle-summary.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
        shutil.rmtree(work, ignore_errors=True)
    return results


def _enter_root(console: "SerialConsole") -> None:
    console.sendline("sudo -i")
    console.read_until([b"[sudo] password for", b"root@"], timeout_s=30)
    if b"[sudo] password for" in console._buf:
        time.sleep(0.5)
        console.sendline(TEST_PASSWORD_PLAIN)
        console.read_until([b"root@"], timeout_s=30)
    console.clear_buf()


def run_bios_lifecycle(iso_path: Path, expected_sha256: str, evidence_dir: Path) -> dict:
    import re as _re
    import sys as _sys
    tools_dir = str(Path(__file__).resolve().parent)
    if tools_dir not in _sys.path:
        _sys.path.insert(0, tools_dir)
    from gaslux_bios_mbr_lab_common import (
        build_apt_update_check_script,
        build_bios_rollback_script,
        build_bios_uninstall_script,
        capture_mbr_and_gap_digests,
        create_disposable_bios_target,
        enter_root_and_verify_uid0,
        require_positive_rollback_restored,
        validate_rollback_and_uninstall_evidence,
        verify_host_windows_bios_baseline,
        verify_mbr_and_gap_restored,
        verify_post_uninstall_mbr_bytes,
    )

    actual_sha = _sha256_file(iso_path)
    if actual_sha != expected_sha256 or iso_path.stat().st_size != Q4OS_PINNED_SIZE_BYTES:
        raise SystemExit(f"Q4OS ISO mismatch: {actual_sha} / {iso_path.stat().st_size}")
    kvm_ok = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = "kvm" if kvm_ok else "tcg,thread=multi"
    cpu = "host" if kvm_ok else "max"
    work = Path(tempfile.mkdtemp(prefix="gaslux-q4os-bios-lifecycle-"))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    results: dict = {
        "distributionId": "q4os",
        "firmware": "bios",
        "partitionStyle": "mbr",
        "isoSha256": actual_sha,
        "kvmAccelerated": kvm_ok,
        "phases": {},
    }
    try:
        k, i = _discover_q4os_boot(iso_path, work)
        kernel_file = work / "vmlinuz"
        initrd_file = work / "initrd.img"
        _run(["xorriso", "-osirrox", "on", "-indev", str(iso_path), "-extract", f"/{k}", str(kernel_file)])
        _run(["xorriso", "-osirrox", "on", "-indev", str(iso_path), "-extract", f"/{i}", str(initrd_file)])
        disk_info = create_disposable_bios_target(
            work,
            dist_id="q4os",
            iso_sha256=actual_sha,
            root_label="GASLUX_Q4OS",
            run_id="c4" * 16,
            plan_id="c5" * 16,
            disk_gib=26,
        )
        pre_raw = work / "pre-install-mbr.raw"
        _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(disk_info["qcow2"]), str(pre_raw)])
        try:
            mbr_gap_before = capture_mbr_and_gap_digests(pre_raw)
        finally:
            pre_raw.unlink(missing_ok=True)
        password_hash = _crypt_sha512(TEST_PASSWORD_PLAIN)

        seed_img = work / "seed-bios.img"
        _run(["truncate", "-s", "32M", str(seed_img)])
        _run(["mkfs.vfat", "-F", "32", "-n", "GASLUXSEED", str(seed_img)])
        _run(["mmd", "-i", str(seed_img), "::/live", "::/live/pydeps", "::/handoff", "::/scripts", "::/schemas"])
        for item in sorted(ASSETS_LIVE.iterdir()):
            if item.is_file():
                _run(["mcopy", "-i", str(seed_img), str(item), f"::/live/{item.name}"])
        pydeps_dir = work / "pydeps"
        pydeps_dir.mkdir(parents=True, exist_ok=True)
        _run([_sys.executable, "-m", "pip", "install", "--quiet", "--target", str(pydeps_dir), "jsonschema==4.17.3"])
        for entry in sorted(pydeps_dir.iterdir()):
            _run(["mcopy", "-s", "-i", str(seed_img), str(entry), "::/live/pydeps/"])
        schema_file = ASSETS_LIVE.parents[1] / "schemas" / "installation-state.schema.json"
        _run(["mcopy", "-i", str(seed_img), str(schema_file), "::/schemas/installation-state.schema.json"])
        plan_file = work / "installation-plan.json"
        state_file = work / "installation-state.json"
        plan_file.write_text(json.dumps(disk_info["plan"], indent=2), encoding="utf-8")
        state_file.write_text(json.dumps(disk_info["state"], indent=2), encoding="utf-8")
        _run(["mcopy", "-i", str(seed_img), str(plan_file), "::/handoff/installation-plan.json"])
        _run(["mcopy", "-i", str(seed_img), str(state_file), "::/handoff/installation-state.json"])

        p1_script = work / "phase1-bios-install.sh"
        p1_script.write_text(
            "#!/bin/bash\nset -Eeuo pipefail\n"
            "export GASLUX_LIB_DIR=/usr/local/lib/libertix\n"
            "mkdir -p \"$GASLUX_LIB_DIR/schemas\" /run/gaslux-state /run/libertix\n"
            "cp -rf /mnt/seed/live/* \"$GASLUX_LIB_DIR/\"\n"
            "cp -rf /mnt/seed/schemas/* \"$GASLUX_LIB_DIR/schemas/\"\n"
            "chmod +x \"$GASLUX_LIB_DIR\"/*.sh \"$GASLUX_LIB_DIR\"/*.py\n"
            "export PYTHONPATH=\"$GASLUX_LIB_DIR/pydeps${PYTHONPATH:+:$PYTHONPATH}\"\n"
            "cp /mnt/seed/handoff/installation-plan.json /run/gaslux-state/installation-plan.json\n"
            "cp /mnt/seed/handoff/installation-state.json /run/gaslux-state/installation-state.json\n"
            "export INSTALLATION_PLAN_PATH=/run/gaslux-state/installation-plan.json\n"
            "export INSTALLATION_STATE_PATH=/run/gaslux-state/installation-state.json\n"
            "export GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY\n"
            "export GASLUX_Q4OS_SERIAL_CONSOLE=1\n"
            "export LIBERTIX_FIRMWARE_MODE=bios\n"
            "export EXPECTED_PARTITION_STYLE=mbr\n"
            "export SECURE_BOOT_ENABLED=false\n"
            f"export RECOVERY_RUN_ID='{disk_info['run_id']}'\n"
            "export RECOVERY_ROOT_WINDOWS='C:\\LibertixRecovery'\n"
            f"export EXPECTED_MBR_DISK_SIG='{disk_info['mbr_sig']}'\n"
            f"export TARGET_DISK_PARTITION_TABLE_ID='mbr:{disk_info['mbr_sig_hex']}'\n"
            f"export TARGET_DISK_SIZE_BYTES='{disk_info['disk_bytes']}'\n"
            "export TARGET_LOGICAL_SECTOR_SIZE_BYTES=512\n"
            f"export WINDOWS_PARTITION_OFFSET_BYTES='{disk_info['win_off']}'\n"
            f"export WINDOWS_BOOT_PARTITION_OFFSET_BYTES='{disk_info['win_off']}'\n"
            "export MBR_BACKUP=/run/libertix/mbr-before-grub.bin\n"
            f"export USERNAME='{TEST_USER}'\n"
            f"export COMPUTER_NAME='{TEST_HOSTNAME}'\n"
            f"export PASSWORD_HASH='{password_hash}'\n"
            "export NEW_PART=\"$(blkid -L GASLUX_Q4OS)\"\n"
            "export WINDOWS_PART=\"$(blkid -L Windows)\"\n"
            "export WINDOWS_DISK=\"/dev/$(lsblk -dnro PKNAME \"$WINDOWS_PART\" | head -n1)\"\n"
            "export DISK=\"$WINDOWS_DISK\"\n"
            "run_logged() { echo \"+ $*\"; \"$@\"; }\n"
            "partition_number() { lsblk -dnro PARTN \"$1\"; }\n"
            "windows_path_to_relative() { local p=\"${1#*:}\"; p=\"${p//\\\\//}\"; printf '%s\\n' \"${p#/}\"; }\n"
            "source \"$GASLUX_LIB_DIR/libertix-storage-common.sh\"\n"
            "source \"$GASLUX_LIB_DIR/libertix-rollback-common.sh\"\n"
            "source \"$GASLUX_LIB_DIR/libertix-live-context.sh\"\n"
            "source \"$GASLUX_LIB_DIR/gaslux-q4os-install.sh\"\n"
            "set +e\n"
            "( install_q4os_bios_mbr_target_and_bootloader_or_die )\n"
            "rc=$?\n"
            "set -e\n"
            "echo \"GASLUX_RECEIPT_INSTALL_RC=$rc\"\n"
            "exit \"$rc\"\n",
            encoding="utf-8",
        )
        _run(["mcopy", "-i", str(seed_img), str(p1_script), "::/scripts/phase1-bios-install.sh"])

        p1_cmd = [
            "qemu-system-x86_64", "-machine", "q35", "-accel", accel, "-cpu", cpu,
            "-smp", "4" if kvm_ok else "2", "-m", "4096", "-display", "none", "-monitor", "none", "-no-reboot",
            "-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0",
            "-kernel", str(kernel_file), "-initrd", str(initrd_file),
            "-append", "boot=live components console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service",
            "-drive", f"if=none,id=targetdisk,file={disk_info['qcow2']},format=qcow2",
            "-device", "virtio-blk-pci,drive=targetdisk,bootindex=3",
            "-drive", f"if=none,id=labiso,file={iso_path},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=labiso,bootindex=2",
            "-drive", f"if=none,id=seeddisk,file={seed_img},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=seeddisk",
            "-serial", "stdio",
        ]
        p1_log = evidence_dir / "phase1-bios-install.serial.log"
        c1 = SerialConsole(p1_cmd, p1_log)
        try:
            c1.read_until([b"login:"], timeout_s=360 if kvm_ok else 600)
            c1.sendline("user")
            c1.read_until([b"$ ", b"# ", b"Password:"], timeout_s=30)
            c1.sendline("sudo -i")
            c1.read_until([b"# "], timeout_s=30)
            c1.clear_buf()
            c1.sendline("mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed && bash /mnt/seed/scripts/phase1-bios-install.sh")
            c1.read_until([b"\nGASLUX_RECEIPT_INSTALL_RC=0", b"\nGASLUX_RECEIPT_INSTALL_RC=1"], timeout_s=900)
            time.sleep(1)
            c1.sendline("sync && poweroff")
            c1.wait_exit(timeout_s=120)
        finally:
            c1.close()
        _parse_receipt(p1_log.read_text(errors="replace"), "INSTALL")
        results["phases"]["install"] = {"status": "PASS"}

        # Phase 2: pure ISO-free, kernel-free, OVMF-free SeaBIOS boot from installed MBR disk
        p2_cmd = [
            "qemu-system-x86_64", "-machine", "q35", "-accel", accel, "-cpu", cpu,
            "-smp", "4" if kvm_ok else "2", "-m", "4096", "-display", "none", "-monitor", "none", "-no-reboot",
            "-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0",
            "-drive", f"if=none,id=targetdisk,file={disk_info['qcow2']},format=qcow2",
            "-device", "virtio-blk-pci,drive=targetdisk,bootindex=1",
            "-serial", "stdio",
        ]
        p2_log = evidence_dir / "phase2-bios-first-boot.serial.log"
        c2 = SerialConsole(p2_cmd, p2_log)
        try:
            c2.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c2.sendline(TEST_USER)
            c2.read_until([b"Password:"], timeout_s=30)
            c2.sendline(TEST_PASSWORD_PLAIN)
            c2.read_until([b"$ ", b"# "], timeout_s=30)
            c2.clear_buf()
            c2.sendline(
                "test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_FIRST_BOOT_FW=bios || echo GASLUX_RECEIPT_FIRST_BOOT_FW=uefi; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_OS_ID=$(awk -F= '$1==\"ID\"{gsub(/\"/,\"\",$2);print $2}' /etc/os-release)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_Q4OS_VER=$(head -n1 /etc/q4os_version 2>/dev/null || echo missing)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_KERNEL=$(uname -r)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_SRC=$(findmnt -n -o SOURCE /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_FSTYPE=$(findmnt -n -o FSTYPE /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_UUID=$(findmnt -n -o UUID /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                "test -f /boot/grub/grub.cfg && test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_FIRST_BOOT_RC=0"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_FIRST_BOOT_RC=0"], timeout_s=60)
            c2.clear_buf()
            _enter_root(c2)
            # Native Debian/Q4OS update through the installed system's own apt.
            c2.sendline(build_apt_update_check_script("/boot/grub/grub.cfg"))
            c2.read_until([b"\nGASLUX_RECEIPT_UPDATE_RC=0", b"\nGASLUX_RECEIPT_UPDATE_RC=1"], timeout_s=1200)
            time.sleep(1)
            c2.sendline("sync && poweroff")
            c2.wait_exit(timeout_s=120)
        finally:
            c2.close()
        fb = _parse_receipt(p2_log.read_text(errors="replace"), "FIRST_BOOT")
        if fb.get("FW") != "bios" or fb.get("OS_ID") != "debian" or fb.get("ROOT_FSTYPE") != "ext4":
            raise LifecycleError(f"Q4OS FIRST_BOOT validation failed: {fb!r}")
        if fb.get("ROOT_UUID") != disk_info["root_uuid"]:
            raise LifecycleError(f"Q4OS FIRST_BOOT ROOT_UUID mismatch: {fb!r}")
        if not _re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", fb.get("BOOT_ID", "")):
            raise LifecycleError(f"Q4OS FIRST_BOOT invalid BOOT_ID: {fb!r}")
        results["phases"]["firstBoot"] = {
            "status": "PASS",
            "firmware": fb["FW"],
            "osId": fb["OS_ID"],
            "q4osVersion": fb.get("Q4OS_VER"),
            "kernel": fb.get("KERNEL"),
            "bootId": fb["BOOT_ID"],
        }
        upd = _parse_receipt(p2_log.read_text(errors="replace"), "UPDATE")
        if upd.get("STATUS") != "UPDATED" or not upd.get("PKG_NAME") or not upd.get("PKG_BEFORE") or not upd.get("PKG_AFTER") or upd.get("PKG_BEFORE") == upd.get("PKG_AFTER"):
            raise LifecycleError(f"Q4OS UPDATE receipt incomplete or not updated: {upd!r}")
        results["phases"]["update"] = {
            "status": "PASS",
            "updateStatus": upd["STATUS"],
            "pkgName": upd["PKG_NAME"],
            "pkgBefore": upd["PKG_BEFORE"],
            "pkgAfter": upd["PKG_AFTER"],
        }

        # Phase 3: post-update ISO-free SeaBIOS reboot (new boot, same root UUID)
        p3_log = evidence_dir / "phase3-bios-reboot.serial.log"
        c3 = SerialConsole(p2_cmd, p3_log)
        try:
            c3.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c3.sendline(TEST_USER)
            c3.read_until([b"Password:"], timeout_s=30)
            c3.sendline(TEST_PASSWORD_PLAIN)
            c3.read_until([b"$ ", b"# "], timeout_s=30)
            c3.clear_buf()
            c3.sendline(
                "test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_FW=bios || echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_FW=uefi; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_OS_ID=$(awk -F= '$1==\"ID\"{gsub(/\"/,\"\",$2);print $2}' /etc/os-release)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_KERNEL=$(uname -r)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_FSTYPE=$(findmnt -n -o FSTYPE /)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_UUID=$(findmnt -n -o UUID /)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                "test -f /boot/grub/grub.cfg && test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"
            )
            c3.read_until([b"\nGASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"], timeout_s=60)
            time.sleep(1)
            c3.sendline("sudo poweroff")
            c3.wait_exit(timeout_s=120)
        finally:
            c3.close()
        rb = _parse_receipt(p3_log.read_text(errors="replace"), "POST_UPDATE_REBOOT")
        if rb.get("FW") != "bios" or rb.get("OS_ID") != "debian" or rb.get("ROOT_FSTYPE") != "ext4":
            raise LifecycleError(f"Q4OS POST_UPDATE_REBOOT validation failed: {rb!r}")
        if rb.get("ROOT_UUID") != disk_info["root_uuid"]:
            raise LifecycleError(f"Q4OS POST_UPDATE_REBOOT ROOT_UUID mismatch: {rb!r}")
        if not _re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", rb.get("BOOT_ID", "")) or rb["BOOT_ID"] == fb["BOOT_ID"]:
            raise LifecycleError(f"Q4OS POST_UPDATE_REBOOT BOOT_ID invalid or not a new boot: {rb!r}")
        results["phases"]["postUpdateReboot"] = {
            "status": "PASS",
            "firmware": rb["FW"],
            "osId": rb["OS_ID"],
            "kernel": rb.get("KERNEL"),
            "bootId": rb["BOOT_ID"],
        }
        # Phase 4: Cold-boot SeaBIOS live rollback (verify ALL restored bytes BEFORE authorizing uninstall)
        p4_script = work / "phase4-bios-rollback.sh"
        p4_script.write_text(
            build_bios_rollback_script(
                lib_dir_var="Q4OS_LIB_DIR",
                install_script_name="gaslux-q4os-install.sh",
                rollback_fn="rollback_q4os_bios_mbr_or_die",
                root_label="GASLUX_Q4OS",
                disk_info=disk_info,
                extra_exports="export GASLUX_EXPERIMENTAL_Q4OS_BACKEND=1\nexport GASLUX_Q4OS_LAB_VM_WRITE_OPT_IN=1\n",
            ),
            encoding="utf-8",
        )
        _run(["mcopy", "-i", str(seed_img), str(p4_script), "::/scripts/phase4-bios-rollback.sh"])
        p4_log = evidence_dir / "phase4-bios-rollback.serial.log"
        c4 = SerialConsole(p1_cmd, p4_log)
        try:
            c4.read_until([b"login:"], timeout_s=360 if kvm_ok else 600)
            c4.sendline("user")
            c4.read_until([b"$ ", b"# ", b"Password:"], timeout_s=30)
            enter_root_and_verify_uid0(c4, TEST_PASSWORD_PLAIN)
            c4.clear_buf()
            c4.sendline("mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed && bash /mnt/seed/scripts/phase4-bios-rollback.sh")
            c4.read_until([b"\nGASLUX_RECEIPT_ROLLBACK_RC=0", b"\nGASLUX_RECEIPT_ROLLBACK_RC=1"], timeout_s=600)
            c4.sendline("sync && poweroff")
            c4.wait_exit(timeout_s=120)
        finally:
            c4.close()
        p4_text = p4_log.read_text(errors="replace")
        _parse_receipt(p4_text, "ROLLBACK")
        require_positive_rollback_restored(p4_text)
        post_rb_raw = work / "post-rollback-pre-uninstall.raw"
        _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(disk_info["qcow2"]), str(post_rb_raw)])
        try:
            gap_checks = verify_mbr_and_gap_restored(post_rb_raw, mbr_gap_before)
        finally:
            post_rb_raw.unlink(missing_ok=True)
        results["phases"]["rollback"] = {"status": "PASS", "mbrGapChecks": gap_checks}

        # Phase 5: Only after RESTORED + host byte verify, remove owned partition 3
        p5_script = work / "phase5-bios-uninstall.sh"
        p5_script.write_text(
            build_bios_uninstall_script(root_label="GASLUX_Q4OS", disk_info=disk_info, part_num=3),
            encoding="utf-8",
        )
        _run(["mcopy", "-i", str(seed_img), str(p5_script), "::/scripts/phase5-bios-uninstall.sh"])
        p5_log = evidence_dir / "phase5-bios-uninstall.serial.log"
        c5 = SerialConsole(p1_cmd, p5_log)
        try:
            c5.read_until([b"login:"], timeout_s=360 if kvm_ok else 600)
            c5.sendline("user")
            c5.read_until([b"$ ", b"# ", b"Password:"], timeout_s=30)
            enter_root_and_verify_uid0(c5, TEST_PASSWORD_PLAIN)
            c5.clear_buf()
            c5.sendline("mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed && bash /mnt/seed/scripts/phase5-bios-uninstall.sh")
            c5.read_until([b"\nGASLUX_RECEIPT_UNINSTALL_RC=0", b"\nGASLUX_RECEIPT_UNINSTALL_RC=1"], timeout_s=600)
            c5.sendline("sync && poweroff")
            c5.wait_exit(timeout_s=120)
        finally:
            c5.close()
        un_rec = _parse_receipt(p5_log.read_text(errors="replace"), "UNINSTALL")
        if un_rec.get("PART_NUM") != "3" or un_rec.get("OWNER") != disk_info["run_id"]:
            raise LifecycleError(f"Q4OS BIOS uninstall receipt mismatch: {un_rec!r}")
        post_un_raw = work / "post-uninstall.raw"
        _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(disk_info["qcow2"]), str(post_un_raw)])
        try:
            post_un_checks = verify_post_uninstall_mbr_bytes(post_un_raw, mbr_gap_before, removed_part_num=3)
        finally:
            post_un_raw.unlink(missing_ok=True)
        results["phases"]["uninstall"] = {"status": "PASS", "postUninstallMbrChecks": post_un_checks}
        validate_rollback_and_uninstall_evidence(
            p4_text,
            rollback_ok=results["phases"]["rollback"]["status"] == "PASS",
            uninstall_ok=results["phases"]["uninstall"]["status"] == "PASS",
            mbr_gap_restored=all(gap_checks.values()) and all(post_un_checks.values()),
        )
        results["hostWindowsBaseline"] = verify_host_windows_bios_baseline(
            work, disk_info, expect_target_part_removed=3,
        )
        results["status"] = "PASS"
    except Exception as exc:
        results["status"] = "FAIL"
        results["error"] = str(exc)
        raise
    finally:
        (evidence_dir / "bios-lifecycle-summary.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
        shutil.rmtree(work, ignore_errors=True)
    return results


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--iso", type=Path, required=True)
    p.add_argument("--sha256", required=True)
    p.add_argument("--evidence-dir", type=Path, required=True)
    p.add_argument("--firmware", choices=("uefi", "bios"), default="uefi")
    p.add_argument(
        "--baseline-kernel-version",
        default=None,
        help="Lab only: install this older authenticated linux-image-cloud-amd64 version, then require APT to upgrade it.",
    )
    p.add_argument(
        "--secure-boot-observation",
        metavar="CANDIDATE_HEAD",
        default=None,
        help="Lab only: run the guest Secure Boot observer bound to this 40-hex candidate HEAD and "
        "export the lifecycle runner's host binding for the retrieved observation.",
    )
    p.add_argument(
        "--ovmf-dir",
        type=Path,
        default=None,
        help="Lab only: use OVMF_CODE_4M.secboot.fd, OVMF_VARS_4M.fd and OVMF_VARS_4M.ms.fd "
        "from this directory (already hash-verified by the caller) instead of the runner's.",
    )
    p.add_argument(
        "--ovmf-provenance",
        default=None,
        help="Lab only: package/version/hash description recorded in the firmware receipt.",
    )
    a = p.parse_args()
    if a.firmware == "bios":
        print(json.dumps(run_bios_lifecycle(a.iso, a.sha256, a.evidence_dir), indent=2))
        return 0
    try:
        baseline = validate_baseline_kernel_version(a.baseline_kernel_version or None)
        candidate = a.secure_boot_observation or None
        if candidate is not None and not CANDIDATE_HEAD_RE.fullmatch(candidate):
            raise LifecycleError("--secure-boot-observation needs a 40-hex candidate HEAD")
    except LifecycleError as exc:
        p.error(str(exc))
    print(json.dumps(run_lifecycle(
        a.iso, a.sha256, a.evidence_dir, baseline, candidate,
        ovmf_dir=a.ovmf_dir, ovmf_provenance=a.ovmf_provenance,
    ), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
