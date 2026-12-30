"""Q4OS owned EFI rollback against stubbed NVRAM; no real disk or firmware is touched."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

LIVE = Path(__file__).resolve().parents[2] / "assets" / "live"
RUN_ID = "q4os-tx-" + "e6" * 12
ESP_GUID = "e808912f-ba34-4d08-a4f6-db2e664829d6"
# efibootmgr -v from Actions run 52644916667 after the signed-chain install.
NVRAM = (
    "BootCurrent: 0004\n"
    "BootOrder: 0004,0001,0002,0003,0000\n"
    "Boot0001* UEFI Misc Device\tPciRoot(0x0)/Pci(0x4,0x0){auto_created_boot_option}\n"
    f"Boot0004* Gaslux-Q4OS\tHD(1,GPT,{ESP_GUID.upper()},0x800,0x80000)"
    "/File(\\EFI\\Gaslux-Q4OS\\shimx64.efi)\n"
)


def _stub(bindir: Path, name: str, body: str) -> None:
    stub = bindir / name
    stub.write_text("#!/bin/bash\n" + body, encoding="utf-8")
    stub.chmod(0o755)


DISK_GUID = "5f0c3a8e-1d2b-4c6a-9e7f-0a1b2c3d4e5f"
ESP_START, ESP_SIZE = "2048", "268435456"
OWNER_IDENTITY = ("1", ESP_GUID, DISK_GUID, ESP_START, ESP_SIZE)


def _rollback(
    tmp_path: Path,
    owner_loader: str,
    *,
    mounted: str | None = "vda1",
    live: tuple[str, ...] = ("1", ESP_GUID.upper(), DISK_GUID.upper(), ESP_START, ESP_SIZE),
    partuuid_devs: tuple[str, ...] = ("vda1",),
    disk_ptuuids: tuple[str, ...] = (DISK_GUID, ""),
    marker_identity: tuple[str, ...] = OWNER_IDENTITY,
) -> tuple[subprocess.CompletedProcess, Path]:
    if os.name != "posix" or not all(shutil.which(t) for t in ("bash", "python3", "sha256sum")):
        pytest.skip("rollback harness requires POSIX bash, python3 and sha256sum")
    target = tmp_path / "target"
    owned = target / "boot/efi/EFI/Gaslux-Q4OS"
    owned.mkdir(parents=True)
    (owned / "shimx64.efi").write_bytes(b"shim")
    (target / "boot/efi/EFI/Microsoft/Boot").mkdir(parents=True)
    (target / "boot/efi/EFI/Microsoft/Boot/bootmgfw.efi").write_bytes(b"windows")
    num, guid, *disk_tail = marker_identity
    (owned / ".gaslux-owner").write_text(
        "\n".join([RUN_ID, "0004", num, guid, owner_loader, *disk_tail]) + "\n", encoding="utf-8"
    )
    # Fake block devices are regular files so realpath -e resolves them.
    devdir = tmp_path / "dev"
    devdir.mkdir()
    for name in {mounted, *partuuid_devs} - {None}:
        (devdir / name).write_bytes(b"")
    dev = lambda name: str(devdir / name)  # noqa: E731
    bindir = tmp_path / "bin"
    bindir.mkdir()
    calls = tmp_path / "efibootmgr.calls"
    _stub(
        bindir,
        "efibootmgr",
        f"echo \"$*\" >> '{calls}'\nif [ \"$1\" = -v ]; then cat '{tmp_path / 'nvram'}'; fi\n",
    )
    esp_mnt = (target / "boot/efi").resolve()
    _stub(
        bindir,
        "findmnt",
        f"[ \"$*\" = '-n -o SOURCE --mountpoint {esp_mnt}' ] && echo '{dev(mounted)}'\n"
        if mounted
        else "exit 1\n",
    )
    (tmp_path / "disks").write_text("\n".join(disk_ptuuids) + "\n", encoding="utf-8")
    _stub(
        bindir,
        "lsblk",
        f"if [ \"$*\" = '-bdnr -o PARTN,PARTUUID,PTUUID,START,SIZE -- {dev(mounted) if mounted else ''}' ]; "
        f"then echo '{' '.join(live)}'; elif [ \"$*\" = '-dnr -o PTUUID' ]; then cat '{tmp_path / 'disks'}'; "
        "else exit 1; fi\n",
    )
    (tmp_path / "partuuid").write_text("".join(dev(d) + "\n" for d in partuuid_devs), encoding="utf-8")
    _stub(
        bindir,
        "blkid",
        f"[ \"$*\" = '-c /dev/null -o device -t PARTUUID={ESP_GUID}' ] && cat '{tmp_path / 'partuuid'}'\n",
    )
    (tmp_path / "nvram").write_text(NVRAM, encoding="utf-8")
    script = tmp_path / "install.sh"
    script.write_text(
        (LIVE / "gaslux-q4os-install.sh").read_text(encoding="utf-8").replace("/mnt/target", str(target)),
        encoding="utf-8",
    )
    proc = subprocess.run(
        ["bash", "-c", f"run_logged(){{ \"$@\"; }}; source '{script}'; rollback_q4os_efi_or_die '{RUN_ID}'"],
        env={**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "GASLUX_LIB_DIR": str(LIVE)},
        capture_output=True,
        text=True,
    )
    return proc, calls


def test_signed_chain_rollback_deletes_owned_shim_entry(tmp_path: Path) -> None:
    proc, calls = _rollback(tmp_path, "\\EFI\\Gaslux-Q4OS\\shimx64.efi")
    assert proc.returncode == 0, proc.stderr
    assert "-b 0004 -B" in calls.read_text(encoding="utf-8").splitlines()
    assert not (tmp_path / "target/boot/efi/EFI/Gaslux-Q4OS").exists()
    assert (tmp_path / "target/boot/efi/EFI/Microsoft/Boot/bootmgfw.efi").read_bytes() == b"windows"


def test_rollback_refuses_entry_whose_loader_differs_from_owner_record(tmp_path: Path) -> None:
    proc, calls = _rollback(tmp_path, "\\EFI\\Gaslux-Q4OS\\grubx64.efi")
    assert proc.returncode != 0
    assert "does not match owned Gaslux-Q4OS entry" in proc.stderr
    assert "-b 0004 -B" not in calls.read_text(encoding="utf-8").splitlines()
    assert (tmp_path / "target/boot/efi/EFI/Gaslux-Q4OS").exists()


_CLONE = "0b1c2d3e-0000-4000-8000-00000000abcd"


@pytest.mark.parametrize(
    "overrides, reason",
    [
        # cloned marker copied onto a different ESP
        ({"mounted": "vdb1", "live": ("1", _CLONE, DISK_GUID, ESP_START, ESP_SIZE), "partuuid_devs": ("vdb1",)}, "does not match mounted ESP"),
        # same GUID claim, different partition number
        ({"mounted": "vda2", "live": ("2", ESP_GUID, DISK_GUID, ESP_START, ESP_SIZE), "partuuid_devs": ("vda2",)}, "does not match mounted ESP"),
        # same partition identity, different geometry (re-created ESP)
        ({"live": ("1", ESP_GUID, DISK_GUID, "4096", ESP_SIZE)}, "does not match mounted ESP"),
        # same ESP PARTUUID on a different disk GPT GUID
        ({"live": ("1", ESP_GUID, _CLONE, ESP_START, ESP_SIZE)}, "does not match mounted ESP"),
        # exact block-level clone attached: every field matches, identity is duplicated
        ({"partuuid_devs": ("vda1", "vdb1"), "disk_ptuuids": (DISK_GUID, DISK_GUID)}, "PARTUUID is not uniquely identifiable"),
        # PARTUUID unique but disk GPT GUID duplicated
        ({"disk_ptuuids": (DISK_GUID, DISK_GUID.upper())}, "disk GPT GUID"),
        # PARTUUID resolves to a device other than the mounted ESP
        ({"partuuid_devs": ("vdb1",)}, "PARTUUID is not uniquely identifiable"),
        # legacy marker without the install-time disk identity
        ({"marker_identity": ("1", ESP_GUID)}, "does not match mounted ESP"),
        # nothing mounted at the rollback ESP path
        ({"mounted": None}, "no ESP mounted"),
    ],
)
def test_rollback_refuses_when_mounted_esp_is_not_the_uniquely_identified_owner(
    tmp_path: Path, overrides: dict, reason: str
) -> None:
    proc, calls = _rollback(tmp_path, "\\EFI\\Gaslux-Q4OS\\shimx64.efi", **overrides)
    assert proc.returncode != 0
    assert "Refusing Q4OS EFI rollback" in proc.stderr and reason in proc.stderr, proc.stderr
    assert not calls.exists()
    assert (tmp_path / "target/boot/efi/EFI/Gaslux-Q4OS/.gaslux-owner").exists()
