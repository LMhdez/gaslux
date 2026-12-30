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


def _rollback(
    tmp_path: Path,
    owner_loader: str,
    *,
    mounted: str | None = "/dev/vda1",
    live_partn: str = "1",
    live_partuuid: str = ESP_GUID.upper(),
) -> tuple[subprocess.CompletedProcess, Path]:
    if os.name != "posix" or not all(shutil.which(t) for t in ("bash", "python3", "sha256sum")):
        pytest.skip("rollback harness requires POSIX bash, python3 and sha256sum")
    target = tmp_path / "target"
    owned = target / "boot/efi/EFI/Gaslux-Q4OS"
    owned.mkdir(parents=True)
    (owned / "shimx64.efi").write_bytes(b"shim")
    (target / "boot/efi/EFI/Microsoft/Boot").mkdir(parents=True)
    (target / "boot/efi/EFI/Microsoft/Boot/bootmgfw.efi").write_bytes(b"windows")
    (owned / ".gaslux-owner").write_text(
        f"{RUN_ID}\n0004\n1\n{ESP_GUID}\n{owner_loader}\n", encoding="utf-8"
    )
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
        f"[ \"$*\" = '-n -o SOURCE --mountpoint {esp_mnt}' ] && echo '{mounted}'\n"
        if mounted
        else "exit 1\n",
    )
    _stub(bindir, "lsblk", f"[ \"$*\" = '-dn -o PARTN {mounted}' ] && echo ' {live_partn}'\n")
    _stub(bindir, "blkid", f"[ \"$*\" = '-s PARTUUID -o value {mounted}' ] && echo '{live_partuuid}'\n")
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


@pytest.mark.parametrize(
    "mounted, live_partn, live_partuuid",
    [
        ("/dev/vdb1", "1", "0b1c2d3e-0000-4000-8000-00000000abcd"),  # cloned marker, other ESP
        ("/dev/vda2", "2", ESP_GUID),  # same GUID claim, different partition number
        (None, "1", ESP_GUID),  # nothing mounted at the rollback ESP path
    ],
)
def test_rollback_refuses_marker_that_does_not_match_mounted_esp(
    tmp_path: Path, mounted: str | None, live_partn: str, live_partuuid: str
) -> None:
    proc, calls = _rollback(
        tmp_path,
        "\\EFI\\Gaslux-Q4OS\\shimx64.efi",
        mounted=mounted,
        live_partn=live_partn,
        live_partuuid=live_partuuid,
    )
    assert proc.returncode != 0
    assert "Refusing Q4OS EFI rollback" in proc.stderr
    assert not calls.exists()
    assert (tmp_path / "target/boot/efi/EFI/Gaslux-Q4OS/.gaslux-owner").exists()